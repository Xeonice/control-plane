use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use cp_domain::{
    error::{DomainError, DomainResult},
    ports::RevocationCachePort,
};
use redis::{aio::ConnectionManager, AsyncCommands};
use std::collections::HashMap;
use std::sync::RwLock;
use uuid::Uuid;

const SHARED_REVOKE_TTL_SECS: u64 = 86_400;

pub fn shared_key_jti(jti: &str) -> String {
    format!("revoke:jti:{jti}")
}

pub fn shared_key_actor(tenant_id: &str, actor_id: &str) -> String {
    format!("revoke:actor:{tenant_id}:{actor_id}")
}

pub fn shared_key_proj(tenant_id: &str, actor_id: &str, project_id: &str) -> String {
    format!("revoke:proj:{tenant_id}:{actor_id}:{project_id}")
}

#[derive(Default)]
pub struct InMemoryRevocationCache {
    epochs: RwLock<HashMap<Uuid, i64>>,
    revoked_jtis: RwLock<HashMap<String, DateTime<Utc>>>,
    shared_ts: RwLock<HashMap<String, i64>>,
}

impl InMemoryRevocationCache {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RevocationCachePort for InMemoryRevocationCache {
    async fn set_authz_epoch(&self, principal_id: Uuid, epoch: i64) -> DomainResult<()> {
        self.epochs.write().unwrap().insert(principal_id, epoch);
        Ok(())
    }

    async fn get_authz_epoch(&self, principal_id: Uuid) -> DomainResult<Option<i64>> {
        Ok(self.epochs.read().unwrap().get(&principal_id).copied())
    }

    async fn revoke_jti(&self, jti: &str, ttl_secs: u64) -> DomainResult<()> {
        let exp = Utc::now() + Duration::seconds(ttl_secs as i64);
        self.revoked_jtis
            .write()
            .unwrap()
            .insert(jti.to_string(), exp);
        Ok(())
    }

    async fn is_jti_revoked(&self, jti: &str) -> DomainResult<bool> {
        let now = Utc::now();
        Ok(self
            .revoked_jtis
            .read()
            .unwrap()
            .get(jti)
            .map(|&exp| exp > now)
            .unwrap_or(false))
    }

    async fn write_shared_revocation(
        &self,
        tenant_id: Option<Uuid>,
        actor_id: Uuid,
        project_id: Option<Uuid>,
        jti: Option<&str>,
        revoke_before: i64,
    ) -> DomainResult<()> {
        if let Some(j) = jti {
            self.revoke_jti(j, SHARED_REVOKE_TTL_SECS).await?;
        }
        let tid = tenant_id
            .map(|t| t.to_string())
            .unwrap_or_else(|| "_".into());
        let aid = actor_id.to_string();
        let key = match project_id {
            Some(pid) => shared_key_proj(&tid, &aid, &pid.to_string()),
            None => shared_key_actor(&tid, &aid),
        };
        let mut map = self.shared_ts.write().unwrap();
        let prev = map.get(&key).copied().unwrap_or(i64::MIN);
        map.insert(key, prev.max(revoke_before));
        Ok(())
    }
}

#[derive(Clone)]
pub struct RedisRevocationCache {
    conn: ConnectionManager,
}

impl RedisRevocationCache {
    pub async fn connect(redis_url: &str) -> DomainResult<Self> {
        let client = redis::Client::open(redis_url)
            .map_err(|e| DomainError::Internal(format!("redis client open failed: {e}")))?;
        let conn = ConnectionManager::new(client)
            .await
            .map_err(|e| DomainError::Internal(format!("redis connect failed: {e}")))?;
        Ok(Self { conn })
    }
}

#[async_trait]
impl RevocationCachePort for RedisRevocationCache {
    async fn set_authz_epoch(&self, principal_id: Uuid, epoch: i64) -> DomainResult<()> {
        let mut c = self.conn.clone();
        let key = format!("cp:authz_epoch:{principal_id}");
        c.set::<_, _, ()>(&key, epoch)
            .await
            .map_err(|e| DomainError::Internal(format!("redis set epoch failed: {e}")))?;
        let shared_epoch_key = format!("revoke:epoch:_:{principal_id}");
        let existing: Option<i64> = c.get(&shared_epoch_key).await.ok().flatten();
        let eff = existing.map_or(epoch, |prev| prev.max(epoch));
        let _: Result<(), _> = c.set_ex(&shared_epoch_key, eff, SHARED_REVOKE_TTL_SECS).await;
        Ok(())
    }

    async fn get_authz_epoch(&self, principal_id: Uuid) -> DomainResult<Option<i64>> {
        let mut c = self.conn.clone();
        let key = format!("cp:authz_epoch:{principal_id}");
        c.get(key)
            .await
            .map_err(|e| DomainError::Internal(format!("redis get epoch failed: {e}")))
    }

    async fn revoke_jti(&self, jti: &str, ttl_secs: u64) -> DomainResult<()> {
        let mut c = self.conn.clone();
        let ttl = ttl_secs.max(60);
        // Write Consensus C canonical key `revoke:jti:{jti}`
        c.set_ex::<_, _, ()>(shared_key_jti(jti), "1", ttl)
            .await
            .map_err(|e| DomainError::Internal(format!("redis set_ex jti failed: {e}")))
    }

    async fn is_jti_revoked(&self, jti: &str) -> DomainResult<bool> {
        let mut c = self.conn.clone();
        let v: Option<String> = c
            .get(shared_key_jti(jti))
            .await
            .map_err(|e| DomainError::Internal(format!("redis get jti failed: {e}")))?;
        Ok(v.is_some())
    }

    async fn write_shared_revocation(
        &self,
        tenant_id: Option<Uuid>,
        actor_id: Uuid,
        project_id: Option<Uuid>,
        jti: Option<&str>,
        revoke_before: i64,
    ) -> DomainResult<()> {
        let mut c = self.conn.clone();
        if let Some(j) = jti {
            c.set_ex::<_, _, ()>(shared_key_jti(j), "1", SHARED_REVOKE_TTL_SECS)
                .await
                .map_err(|e| DomainError::Internal(format!("redis set_ex revoke:jti failed: {e}")))?;
        }
        let tid = tenant_id
            .map(|t| t.to_string())
            .unwrap_or_else(|| "_".into());
        let aid = actor_id.to_string();
        let key = match project_id {
            Some(pid) => shared_key_proj(&tid, &aid, &pid.to_string()),
            None => shared_key_actor(&tid, &aid),
        };
        let existing: Option<i64> = c.get(&key).await.ok().flatten();
        let effective = existing.map_or(revoke_before, |prev| prev.max(revoke_before));
        c.set_ex::<_, _, ()>(key, effective, SHARED_REVOKE_TTL_SECS)
            .await
            .map_err(|e| DomainError::Internal(format!("redis set_ex shared revoke failed: {e}")))
    }
}
