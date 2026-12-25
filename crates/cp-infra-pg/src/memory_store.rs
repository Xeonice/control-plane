use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cp_domain::{
    audit::{AuditQuery, AuditRecord},
    authorization::{PolicyProfile, Role, RoleBinding},
    error::{DomainError, DomainResult},
    governance_sync::{BifrostBinding, BifrostEntityKind, OutboxMessage, OutboxStatus},
    identity::{
        AccessToken, AuthSession, IdpLink, IdpProvider, LocalCredential, Principal, PrincipalStatus,
    },
    organization::{Project, Tenant},
    ports::ControlPlaneStore,
    token_issuance::{SigningKey, SigningKeyStatus},
};
use std::collections::HashMap;
use std::sync::RwLock;
use uuid::Uuid;

#[derive(Default)]
struct State {
    principals: HashMap<Uuid, Principal>,
    credentials: HashMap<Uuid, LocalCredential>,
    idp_providers: HashMap<Uuid, IdpProvider>,
    idp_links: Vec<IdpLink>,
    sessions: HashMap<Uuid, AuthSession>,
    access_tokens: HashMap<Uuid, AccessToken>,
    tenants: HashMap<Uuid, Tenant>,
    projects: HashMap<Uuid, Project>,
    roles: HashMap<Uuid, Role>,
    policy_profiles: HashMap<Uuid, PolicyProfile>,
    role_bindings: HashMap<Uuid, RoleBinding>,
    signing_keys: HashMap<String, SigningKey>,
    bifrost_bindings: HashMap<Uuid, BifrostBinding>,
    outbox: HashMap<Uuid, OutboxMessage>,
    audits: Vec<AuditRecord>,
}

/// Thread-safe in-memory store mirroring every PostgreSQL constraint & serial Outbox lock.
#[derive(Default)]
pub struct InMemoryStore {
    state: RwLock<State>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ControlPlaneStore for InMemoryStore {
    async fn create_principal(&self, p: &Principal) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        if s.principals.values().any(|x| x.username == p.username) {
            return Err(DomainError::Conflict(format!(
                "username '{}' already exists",
                p.username
            )));
        }
        if let Some(email) = &p.email {
            if s.principals
                .values()
                .any(|x| x.email.as_deref() == Some(email.as_str()))
            {
                return Err(DomainError::Conflict(format!(
                    "email '{email}' already exists"
                )));
            }
        }
        s.principals.insert(p.id, p.clone());
        Ok(())
    }

    async fn update_principal(&self, p: &Principal) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        if !s.principals.contains_key(&p.id) {
            return Err(DomainError::NotFound("principal not found".into()));
        }
        s.principals.insert(p.id, p.clone());
        Ok(())
    }

    async fn get_principal(&self, id: Uuid) -> DomainResult<Option<Principal>> {
        Ok(self.state.read().unwrap().principals.get(&id).cloned())
    }

    async fn get_principal_by_username(&self, username: &str) -> DomainResult<Option<Principal>> {
        let needle = username.trim().to_ascii_lowercase();
        Ok(self
            .state
            .read()
            .unwrap()
            .principals
            .values()
            .find(|p| p.username == needle || p.email.as_deref() == Some(needle.as_str()))
            .cloned())
    }

    async fn list_principals(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Principal>> {
        let s = self.state.read().unwrap();
        let mut out: Vec<Principal> = s
            .principals
            .values()
            .filter(|p| {
                p.status != PrincipalStatus::Deleted
                    && match tenant_id {
                        None => true,
                        Some(tid) => {
                            p.primary_tenant_id == Some(tid)
                                || s.role_bindings
                                    .values()
                                    .any(|b| b.principal_id == p.id && b.scope.tenant_id() == Some(tid))
                        }
                    }
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(out)
    }

    async fn upsert_local_credential(&self, cred: &LocalCredential) -> DomainResult<()> {
        self.state
            .write()
            .unwrap()
            .credentials
            .insert(cred.principal_id, cred.clone());
        Ok(())
    }

    async fn get_local_credential(
        &self,
        principal_id: Uuid,
    ) -> DomainResult<Option<LocalCredential>> {
        Ok(self
            .state
            .read()
            .unwrap()
            .credentials
            .get(&principal_id)
            .cloned())
    }

    async fn upsert_idp_provider(&self, idp: &IdpProvider) -> DomainResult<()> {
        self.state
            .write()
            .unwrap()
            .idp_providers
            .insert(idp.id, idp.clone());
        Ok(())
    }

    async fn get_idp_provider_by_slug(&self, slug: &str) -> DomainResult<Option<IdpProvider>> {
        Ok(self
            .state
            .read()
            .unwrap()
            .idp_providers
            .values()
            .find(|i| i.slug == slug)
            .cloned())
    }

    async fn list_idp_providers(&self) -> DomainResult<Vec<IdpProvider>> {
        let mut list: Vec<_> = self
            .state
            .read()
            .unwrap()
            .idp_providers
            .values()
            .cloned()
            .collect();
        list.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(list)
    }

    async fn upsert_idp_link(&self, link: &IdpLink) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        if let Some(existing) = s
            .idp_links
            .iter_mut()
            .find(|l| l.idp_provider_id == link.idp_provider_id && l.external_sub == link.external_sub)
        {
            *existing = link.clone();
        } else {
            s.idp_links.push(link.clone());
        }
        Ok(())
    }

    async fn get_idp_link(
        &self,
        idp_provider_id: Uuid,
        external_sub: &str,
    ) -> DomainResult<Option<IdpLink>> {
        Ok(self
            .state
            .read()
            .unwrap()
            .idp_links
            .iter()
            .find(|l| l.idp_provider_id == idp_provider_id && l.external_sub == external_sub)
            .cloned())
    }

    async fn create_auth_session(&self, sess: &AuthSession) -> DomainResult<()> {
        self.state
            .write()
            .unwrap()
            .sessions
            .insert(sess.id, sess.clone());
        Ok(())
    }

    async fn update_auth_session(&self, sess: &AuthSession) -> DomainResult<()> {
        self.state
            .write()
            .unwrap()
            .sessions
            .insert(sess.id, sess.clone());
        Ok(())
    }

    async fn get_auth_session_by_hash(&self, hash: &str) -> DomainResult<Option<AuthSession>> {
        Ok(self
            .state
            .read()
            .unwrap()
            .sessions
            .values()
            .find(|s| s.refresh_token_hash == hash)
            .cloned())
    }

    async fn revoke_session_family(&self, family_id: Uuid, reason: &str) -> DomainResult<u64> {
        let mut s = self.state.write().unwrap();
        let now = Utc::now();
        let mut count = 0u64;
        for sess in s.sessions.values_mut() {
            if sess.token_family_id == family_id && sess.revoked_at.is_none() {
                sess.revoked_at = Some(now);
                sess.revoke_reason = Some(reason.to_string());
                count += 1;
            }
        }
        Ok(count)
    }

    async fn revoke_all_principal_sessions(
        &self,
        principal_id: Uuid,
        reason: &str,
    ) -> DomainResult<u64> {
        let mut s = self.state.write().unwrap();
        let now = Utc::now();
        let mut count = 0u64;
        for sess in s.sessions.values_mut() {
            if sess.principal_id == principal_id && sess.revoked_at.is_none() {
                sess.revoked_at = Some(now);
                sess.revoke_reason = Some(reason.to_string());
                count += 1;
            }
        }
        Ok(count)
    }

    async fn create_access_token(&self, t: &AccessToken) -> DomainResult<()> {
        self.state
            .write()
            .unwrap()
            .access_tokens
            .insert(t.id, t.clone());
        Ok(())
    }

    async fn get_access_token_by_hash(&self, hash: &str) -> DomainResult<Option<AccessToken>> {
        Ok(self
            .state
            .read()
            .unwrap()
            .access_tokens
            .values()
            .find(|t| t.token_hash == hash)
            .cloned())
    }

    async fn list_access_tokens(&self, principal_id: Uuid) -> DomainResult<Vec<AccessToken>> {
        let mut list: Vec<_> = self
            .state
            .read()
            .unwrap()
            .access_tokens
            .values()
            .filter(|t| t.principal_id == principal_id)
            .cloned()
            .collect();
        list.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(list)
    }

    async fn revoke_access_token(
        &self,
        token_id: Uuid,
        principal_id: Option<Uuid>,
    ) -> DomainResult<bool> {
        let mut s = self.state.write().unwrap();
        if let Some(t) = s.access_tokens.get_mut(&token_id) {
            if let Some(pid) = principal_id {
                if t.principal_id != pid {
                    return Ok(false);
                }
            }
            t.revoke(Utc::now());
            return Ok(true);
        }
        Ok(false)
    }

    async fn revoke_all_principal_tokens(&self, principal_id: Uuid) -> DomainResult<u64> {
        let mut s = self.state.write().unwrap();
        let now = Utc::now();
        let mut n = 0u64;
        for t in s.access_tokens.values_mut() {
            if t.principal_id == principal_id && t.revoked_at.is_none() {
                t.revoke(now);
                n += 1;
            }
        }
        Ok(n)
    }

    async fn create_tenant(&self, t: &Tenant) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        if s.tenants.values().any(|x| x.slug == t.slug) {
            return Err(DomainError::Conflict(format!(
                "tenant slug '{}' already exists",
                t.slug
            )));
        }
        s.tenants.insert(t.id, t.clone());
        Ok(())
    }

    async fn update_tenant(&self, t: &Tenant) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        if !s.tenants.contains_key(&t.id) {
            return Err(DomainError::NotFound("tenant not found".into()));
        }
        s.tenants.insert(t.id, t.clone());
        Ok(())
    }

    async fn get_tenant(&self, id: Uuid) -> DomainResult<Option<Tenant>> {
        Ok(self.state.read().unwrap().tenants.get(&id).cloned())
    }

    async fn get_tenant_by_slug(&self, slug: &str) -> DomainResult<Option<Tenant>> {
        Ok(self
            .state
            .read()
            .unwrap()
            .tenants
            .values()
            .find(|t| t.slug == slug)
            .cloned())
    }

    async fn list_tenants(&self) -> DomainResult<Vec<Tenant>> {
        let mut out: Vec<_> = self.state.read().unwrap().tenants.values().cloned().collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(out)
    }

    async fn create_project(&self, p: &Project) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        if s.projects
            .values()
            .any(|x| x.tenant_id == p.tenant_id && x.slug == p.slug)
        {
            return Err(DomainError::Conflict(format!(
                "project slug '{}' already exists in tenant",
                p.slug
            )));
        }
        s.projects.insert(p.id, p.clone());
        Ok(())
    }

    async fn update_project(&self, p: &Project) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        if !s.projects.contains_key(&p.id) {
            return Err(DomainError::NotFound("project not found".into()));
        }
        s.projects.insert(p.id, p.clone());
        Ok(())
    }

    async fn get_project(&self, id: Uuid) -> DomainResult<Option<Project>> {
        Ok(self.state.read().unwrap().projects.get(&id).cloned())
    }

    async fn list_projects(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Project>> {
        let mut out: Vec<_> = self
            .state
            .read()
            .unwrap()
            .projects
            .values()
            .filter(|p| tenant_id.map(|tid| p.tenant_id == tid).unwrap_or(true))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(out)
    }

    async fn upsert_role(&self, r: &Role) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        if s.roles
            .values()
            .any(|x| x.id != r.id && x.tenant_id == r.tenant_id && x.slug == r.slug)
        {
            return Err(DomainError::Conflict(format!(
                "role slug '{}' already exists",
                r.slug
            )));
        }
        s.roles.insert(r.id, r.clone());
        Ok(())
    }

    async fn get_role(&self, id: Uuid) -> DomainResult<Option<Role>> {
        Ok(self.state.read().unwrap().roles.get(&id).cloned())
    }

    async fn get_role_by_slug(
        &self,
        tenant_id: Option<Uuid>,
        slug: &str,
    ) -> DomainResult<Option<Role>> {
        Ok(self
            .state
            .read()
            .unwrap()
            .roles
            .values()
            .find(|r| r.tenant_id == tenant_id && r.slug == slug)
            .cloned())
    }

    async fn list_roles(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<Role>> {
        let mut out: Vec<_> = self
            .state
            .read()
            .unwrap()
            .roles
            .values()
            .filter(|r| match tenant_id {
                None => true,
                Some(tid) => r.tenant_id.is_none() || r.tenant_id == Some(tid),
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| b.is_system.cmp(&a.is_system).then(a.slug.cmp(&b.slug)));
        Ok(out)
    }

    async fn delete_role(&self, id: Uuid) -> DomainResult<bool> {
        Ok(self.state.write().unwrap().roles.remove(&id).is_some())
    }

    async fn upsert_policy_profile(&self, p: &PolicyProfile) -> DomainResult<()> {
        self.state
            .write()
            .unwrap()
            .policy_profiles
            .insert(p.id, p.clone());
        Ok(())
    }

    async fn get_policy_profile(&self, id: Uuid) -> DomainResult<Option<PolicyProfile>> {
        Ok(self.state.read().unwrap().policy_profiles.get(&id).cloned())
    }

    async fn list_policy_profiles(&self, tenant_id: Option<Uuid>) -> DomainResult<Vec<PolicyProfile>> {
        let mut out: Vec<_> = self
            .state
            .read()
            .unwrap()
            .policy_profiles
            .values()
            .filter(|p| match tenant_id {
                None => true,
                Some(tid) => p.tenant_id.is_none() || p.tenant_id == Some(tid),
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(out)
    }

    async fn create_role_binding(&self, b: &RoleBinding) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        let dup = s.role_bindings.values().any(|x| {
            x.principal_id == b.principal_id
                && x.role_id == b.role_id
                && x.scope == b.scope
                && x.effect == b.effect
        });
        if dup {
            return Err(DomainError::Conflict("role binding already exists".into()));
        }
        s.role_bindings.insert(b.id, b.clone());
        Ok(())
    }

    async fn get_role_binding(&self, id: Uuid) -> DomainResult<Option<RoleBinding>> {
        Ok(self.state.read().unwrap().role_bindings.get(&id).cloned())
    }

    async fn delete_role_binding(&self, id: Uuid) -> DomainResult<bool> {
        Ok(self.state.write().unwrap().role_bindings.remove(&id).is_some())
    }

    async fn list_role_bindings_for_principal(
        &self,
        principal_id: Uuid,
    ) -> DomainResult<Vec<RoleBinding>> {
        Ok(self
            .state
            .read()
            .unwrap()
            .role_bindings
            .values()
            .filter(|b| b.principal_id == principal_id)
            .cloned()
            .collect())
    }

    async fn list_all_role_bindings(
        &self,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
    ) -> DomainResult<Vec<RoleBinding>> {
        let mut out: Vec<_> = self
            .state
            .read()
            .unwrap()
            .role_bindings
            .values()
            .filter(|b| {
                let t_ok = tenant_id
                    .map(|tid| b.scope.tenant_id() == Some(tid) || b.scope.tenant_id().is_none())
                    .unwrap_or(true);
                let p_ok = project_id
                    .map(|pid| b.scope.project_id() == Some(pid))
                    .unwrap_or(true);
                t_ok && p_ok
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(out)
    }

    async fn list_active_super_admin_ids(&self) -> DomainResult<Vec<Uuid>> {
        let s = self.state.read().unwrap();
        let now = Utc::now();
        let super_role_id = s
            .roles
            .values()
            .find(|r| r.tenant_id.is_none() && r.slug == "platform_super_admin")
            .map(|r| r.id);
        let Some(rid) = super_role_id else {
            return Ok(Vec::new());
        };
        let ids = s
            .role_bindings
            .values()
            .filter(|b| {
                b.role_id == rid
                    && b.effect == cp_domain::authorization::BindingEffect::Allow
                    && b.is_active(now)
            })
            .filter(|b| {
                s.principals
                    .get(&b.principal_id)
                    .map(|p| p.status == PrincipalStatus::Active)
                    .unwrap_or(false)
            })
            .map(|b| b.principal_id)
            .collect();
        Ok(ids)
    }

    async fn save_signing_key(&self, key: &SigningKey) -> DomainResult<()> {
        self.state
            .write()
            .unwrap()
            .signing_keys
            .insert(key.kid.clone(), key.clone());
        Ok(())
    }

    async fn get_signing_key(&self, kid: &str) -> DomainResult<Option<SigningKey>> {
        Ok(self.state.read().unwrap().signing_keys.get(kid).cloned())
    }

    async fn get_active_signing_key(&self) -> DomainResult<Option<SigningKey>> {
        Ok(self
            .state
            .read()
            .unwrap()
            .signing_keys
            .values()
            .find(|k| k.status == SigningKeyStatus::Active)
            .cloned())
    }

    async fn list_verifiable_signing_keys(&self) -> DomainResult<Vec<SigningKey>> {
        let now = Utc::now();
        let mut keys: Vec<_> = self
            .state
            .read()
            .unwrap()
            .signing_keys
            .values()
            .filter(|k| match k.status {
                SigningKeyStatus::Active => true,
                SigningKeyStatus::VerifyOnly => {
                    k.retire_after.map(|t| t > now).unwrap_or(true)
                }
                SigningKeyStatus::Retired => false,
            })
            .cloned()
            .collect();
        keys.sort_by(|a, b| b.activated_at.cmp(&a.activated_at));
        Ok(keys)
    }

    async fn retire_expired_signing_keys(&self, now: DateTime<Utc>) -> DomainResult<u64> {
        let mut s = self.state.write().unwrap();
        let mut retired = 0u64;
        for key in s.signing_keys.values_mut() {
            if key.status == SigningKeyStatus::VerifyOnly
                && key.retire_after.map(|t| t <= now).unwrap_or(false)
            {
                key.status = SigningKeyStatus::Retired;
                retired += 1;
            }
        }
        Ok(retired)
    }

    async fn upsert_bifrost_binding(&self, b: &BifrostBinding) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        let existing_id = s
            .bifrost_bindings
            .values()
            .find(|x| {
                x.entity_kind == b.entity_kind
                    && x.tenant_id == b.tenant_id
                    && x.project_id == b.project_id
                    && x.principal_id == b.principal_id
            })
            .map(|x| x.id);
        if let Some(eid) = existing_id {
            if eid != b.id {
                s.bifrost_bindings.remove(&eid);
            }
        }
        s.bifrost_bindings.insert(b.id, b.clone());
        Ok(())
    }

    async fn get_bifrost_binding_by_target(
        &self,
        kind: BifrostEntityKind,
        tenant_id: Option<Uuid>,
        project_id: Option<Uuid>,
        principal_id: Option<Uuid>,
    ) -> DomainResult<Option<BifrostBinding>> {
        Ok(self
            .state
            .read()
            .unwrap()
            .bifrost_bindings
            .values()
            .find(|x| {
                x.entity_kind == kind
                    && x.tenant_id == tenant_id
                    && x.project_id == project_id
                    && x.principal_id == principal_id
            })
            .cloned())
    }

    async fn list_bifrost_bindings(
        &self,
        tenant_id: Option<Uuid>,
        principal_id: Option<Uuid>,
    ) -> DomainResult<Vec<BifrostBinding>> {
        let mut out: Vec<_> = self
            .state
            .read()
            .unwrap()
            .bifrost_bindings
            .values()
            .filter(|b| {
                tenant_id.map(|t| b.tenant_id == Some(t)).unwrap_or(true)
                    && principal_id.map(|p| b.principal_id == Some(p)).unwrap_or(true)
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        Ok(out)
    }

    async fn enqueue_outbox(&self, msg: &OutboxMessage) -> DomainResult<()> {
        self.state
            .write()
            .unwrap()
            .outbox
            .insert(msg.id, msg.clone());
        Ok(())
    }

    async fn claim_next_outbox(&self, now: DateTime<Utc>) -> DomainResult<Option<OutboxMessage>> {
        let mut s = self.state.write().unwrap();
        let processing_keys: std::collections::HashSet<String> = s
            .outbox
            .values()
            .filter(|m| m.status == OutboxStatus::Processing)
            .map(|m| m.aggregate_key.clone())
            .collect();

        let next_id = s
            .outbox
            .values()
            .filter(|m| {
                m.status == OutboxStatus::Pending
                    && m.next_retry_at <= now
                    && !processing_keys.contains(&m.aggregate_key)
            })
            .min_by_key(|m| m.created_at)
            .map(|m| m.id);

        if let Some(id) = next_id {
            let m = s.outbox.get_mut(&id).unwrap();
            m.status = OutboxStatus::Processing;
            m.attempts += 1;
            return Ok(Some(m.clone()));
        }
        Ok(None)
    }

    async fn mark_outbox_done(&self, id: Uuid, now: DateTime<Utc>) -> DomainResult<()> {
        if let Some(m) = self.state.write().unwrap().outbox.get_mut(&id) {
            m.status = OutboxStatus::Done;
            m.processed_at = Some(now);
            m.last_error = None;
        }
        Ok(())
    }

    async fn mark_outbox_retry(&self, msg: &OutboxMessage) -> DomainResult<()> {
        self.state
            .write()
            .unwrap()
            .outbox
            .insert(msg.id, msg.clone());
        Ok(())
    }

    async fn list_outbox_events(&self, limit: i64) -> DomainResult<Vec<OutboxMessage>> {
        let mut out: Vec<_> = self.state.read().unwrap().outbox.values().cloned().collect();
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        out.truncate(limit.max(0) as usize);
        Ok(out)
    }

    async fn append_audit(&self, record: &AuditRecord) -> DomainResult<()> {
        let mut s = self.state.write().unwrap();
        if !s.audits.iter().any(|a| a.id == record.id) {
            s.audits.push(record.clone());
        }
        Ok(())
    }

    async fn append_audit_batch(&self, records: &[AuditRecord]) -> DomainResult<usize> {
        let mut s = self.state.write().unwrap();
        let mut inserted = 0;
        for r in records {
            if !s.audits.iter().any(|a| a.id == r.id) {
                s.audits.push(r.clone());
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    async fn query_audit(&self, q: &AuditQuery) -> DomainResult<Vec<AuditRecord>> {
        let s = self.state.read().unwrap();
        let mut filtered: Vec<_> = s
            .audits
            .iter()
            .filter(|a| q.tenant_id.map(|t| a.tenant_id == Some(t)).unwrap_or(true))
            .filter(|a| {
                q.actor_id
                    .as_deref()
                    .map(|act| a.actor_id.contains(act))
                    .unwrap_or(true)
            })
            .filter(|a| {
                q.action
                    .as_deref()
                    .map(|ac| a.action.contains(ac))
                    .unwrap_or(true)
            })
            .filter(|a| {
                q.source_service
                    .as_deref()
                    .map(|ss| a.source_service == ss)
                    .unwrap_or(true)
            })
            .filter(|a| {
                q.outcome
                    .as_deref()
                    .map(|o| a.outcome.as_str() == o)
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        filtered.sort_by(|a, b| b.occurred_at.cmp(&a.occurred_at));
        let offset = q.offset.unwrap_or(0).max(0) as usize;
        let limit = q.limit.unwrap_or(50).clamp(1, 500) as usize;
        Ok(filtered.into_iter().skip(offset).take(limit).collect())
    }

    async fn ensure_audit_partitions(&self) -> DomainResult<()> {
        Ok(())
    }
}
