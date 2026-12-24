use async_trait::async_trait;
use cp_domain::error::{DomainError, DomainResult};
use cp_domain::governance_sync::RevocationPayload;
use cp_domain::ports::{AgentPlatformPort, FilebaseEnginePort, MemoryEnginePort};
use reqwest::Client;
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct DownstreamClientConfig {
    pub base_url: String,
    pub service_key: String,
}

fn build_client() -> Client {
    Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .expect("build reqwest client")
}

// ============================================================================
// Filebase Connector
// ============================================================================

pub struct HttpFilebaseClient {
    cfg: DownstreamClientConfig,
    client: Client,
}

impl HttpFilebaseClient {
    pub fn new(cfg: DownstreamClientConfig) -> Self {
        Self {
            cfg,
            client: build_client(),
        }
    }
}

#[async_trait]
impl FilebaseEnginePort for HttpFilebaseClient {
    async fn sync_project(
        &self,
        tenant_id: Uuid,
        actor_id: Uuid,
        project_id: Uuid,
        name: &str,
        description: &str,
        dlp_defaults: &serde_json::Value,
        archived: bool,
    ) -> DomainResult<()> {
        let url = format!("{}/api/v1/projects", self.cfg.base_url.trim_end_matches('/'));
        let res = self
            .client
            .post(&url)
            .header("X-Service-Key", &self.cfg.service_key)
            .header("X-Tenant-Id", tenant_id.to_string())
            .header("X-Actor-Id", actor_id.to_string())
            .header("X-Actor-Type", "system")
            .json(&serde_json::json!({
                "id": project_id,
                "name": name,
                "description": description,
                "dlp_defaults": dlp_defaults,
                "archived": archived,
            }))
            .send()
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("filebase sync_project: {e}")))?;

        if !res.status().is_success() {
            let status = res.status();
            let txt = res.text().await.unwrap_or_default();
            return Err(DomainError::ServiceUnavailable(format!(
                "filebase sync_project failed ({status}): {txt}"
            )));
        }
        Ok(())
    }

    async fn revoke_tokens(&self, payload: &RevocationPayload) -> DomainResult<()> {
        let url = format!(
            "{}/internal/tokens/revoke",
            self.cfg.base_url.trim_end_matches('/')
        );
        let res = self
            .client
            .post(&url)
            .header("X-Service-Key", &self.cfg.service_key)
            .json(payload)
            .send()
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("filebase revoke: {e}")))?;

        if !res.status().is_success() {
            let status = res.status();
            let txt = res.text().await.unwrap_or_default();
            return Err(DomainError::ServiceUnavailable(format!(
                "filebase revoke failed ({status}): {txt}"
            )));
        }
        Ok(())
    }

    async fn health_check(&self) -> bool {
        let url = format!("{}/healthz", self.cfg.base_url.trim_end_matches('/'));
        self.client
            .get(url)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }
}

// ============================================================================
// Agent-Platform Connector
// ============================================================================

pub struct HttpAgentPlatformClient {
    cfg: DownstreamClientConfig,
    client: Client,
}

impl HttpAgentPlatformClient {
    pub fn new(cfg: DownstreamClientConfig) -> Self {
        Self {
            cfg,
            client: build_client(),
        }
    }
}

#[async_trait]
impl AgentPlatformPort for HttpAgentPlatformClient {
    async fn revoke_auth(&self, payload: &RevocationPayload) -> DomainResult<()> {
        let url = format!(
            "{}/internal/auth/revoke",
            self.cfg.base_url.trim_end_matches('/')
        );
        let res = self
            .client
            .post(&url)
            .header("X-Service-Key", &self.cfg.service_key)
            .json(payload)
            .send()
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("agent-platform revoke: {e}")))?;

        if !res.status().is_success() {
            let status = res.status();
            let txt = res.text().await.unwrap_or_default();
            return Err(DomainError::ServiceUnavailable(format!(
                "agent-platform revoke failed ({status}): {txt}"
            )));
        }
        Ok(())
    }

    async fn health_check(&self) -> bool {
        let url = format!("{}/healthz", self.cfg.base_url.trim_end_matches('/'));
        self.client
            .get(url)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }
}

// ============================================================================
// Mem0 / Viking-Bridge Connector
// ============================================================================

pub struct HttpMemoryEngineClient {
    cfg: DownstreamClientConfig,
    client: Client,
}

impl HttpMemoryEngineClient {
    pub fn new(cfg: DownstreamClientConfig) -> Self {
        Self {
            cfg,
            client: build_client(),
        }
    }
}

#[async_trait]
impl MemoryEnginePort for HttpMemoryEngineClient {
    async fn revoke_auth(&self, payload: &RevocationPayload) -> DomainResult<()> {
        let url = format!(
            "{}/internal/auth/revoke",
            self.cfg.base_url.trim_end_matches('/')
        );
        let res = self
            .client
            .post(&url)
            .header("X-Service-Key", &self.cfg.service_key)
            .json(payload)
            .send()
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("mem0 revoke: {e}")))?;

        if !res.status().is_success() {
            let status = res.status();
            let txt = res.text().await.unwrap_or_default();
            return Err(DomainError::ServiceUnavailable(format!(
                "mem0 revoke failed ({status}): {txt}"
            )));
        }
        Ok(())
    }

    async fn health_check(&self) -> bool {
        let url = format!("{}/healthz", self.cfg.base_url.trim_end_matches('/'));
        self.client
            .get(url)
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }
}
