use async_trait::async_trait;
use cp_domain::error::DomainResult;
use cp_domain::governance_sync::{CompiledBifrostVkPayload, RevocationPayload};
use cp_domain::identity::IdpProvider;
use cp_domain::ports::{
    AgentPlatformPort, BifrostGatewayPort, BifrostProxyResponse, BifrostRemoteVk,
    ExternalIdentityProfile, ExternalIdpPort, FilebaseEnginePort, MemoryEnginePort,
};
use std::collections::BTreeMap;
use tokio::sync::RwLock;
use uuid::Uuid;

/// Simulated local Bifrost adapter used when `BIFROST_ADMIN_URL` is not configured.
#[derive(Default)]
pub struct NoopBifrostGateway {
    vks: RwLock<BTreeMap<String, BifrostRemoteVk>>,
}

#[async_trait]
impl BifrostGatewayPort for NoopBifrostGateway {
    async fn ensure_customer(&self, name: &str, _budget_usd: f64) -> DomainResult<String> {
        Ok(format!("cust_sim_{name}"))
    }

    async fn ensure_team(
        &self,
        name: &str,
        _customer_id: &str,
        _budget_usd: Option<f64>,
    ) -> DomainResult<String> {
        Ok(format!("team_sim_{name}"))
    }

    async fn create_virtual_key(
        &self,
        payload: &CompiledBifrostVkPayload,
    ) -> DomainResult<BifrostRemoteVk> {
        let id = format!("vk_sim_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let value = format!("sk-bf-sim-{}", Uuid::new_v4().simple());
        let vk = BifrostRemoteVk {
            id: id.clone(),
            name: payload.name.clone(),
            value: Some(value),
            is_active: payload.is_active,
            team_id: payload.team_id.clone(),
            customer_id: payload.customer_id.clone(),
        };
        self.vks.write().await.insert(id, vk.clone());
        Ok(vk)
    }

    async fn update_virtual_key(
        &self,
        vk_id: &str,
        payload: &CompiledBifrostVkPayload,
    ) -> DomainResult<()> {
        if let Some(vk) = self.vks.write().await.get_mut(vk_id) {
            vk.name = payload.name.clone();
            vk.is_active = payload.is_active;
            vk.team_id = payload.team_id.clone();
            vk.customer_id = payload.customer_id.clone();
        }
        Ok(())
    }

    async fn set_virtual_key_active(&self, vk_id: &str, is_active: bool) -> DomainResult<()> {
        if let Some(vk) = self.vks.write().await.get_mut(vk_id) {
            vk.is_active = is_active;
        }
        Ok(())
    }

    async fn list_virtual_keys(&self) -> DomainResult<Vec<BifrostRemoteVk>> {
        Ok(self.vks.read().await.values().cloned().collect())
    }

    async fn proxy_admin_request(
        &self,
        method: &str,
        path_and_query: &str,
        _body: Option<Vec<u8>>,
        _content_type: Option<&str>,
    ) -> DomainResult<BifrostProxyResponse> {
        let body = if path_and_query.starts_with("/api/providers") {
            serde_json::json!({
                "mode": "simulated",
                "providers": [
                    { "name": "anthropic", "status": "configured", "models": ["claude-sonnet-4-5", "claude-3-7-sonnet"] },
                    { "name": "openai", "status": "configured", "models": ["gpt-4o", "gpt-4o-mini"] }
                ]
            })
        } else if path_and_query.starts_with("/api/mcp") {
            serde_json::json!({
                "mode": "simulated",
                "clients": [
                    { "name": "context7", "transport": "http", "status": "connected" },
                    { "name": "mac_host_monitor", "transport": "http", "status": "connected" }
                ]
            })
        } else if path_and_query.starts_with("/api/logs") {
            serde_json::json!({
                "mode": "simulated",
                "logs": []
            })
        } else {
            serde_json::json!({
                "mode": "simulated",
                "method": method,
                "path": path_and_query,
                "status": "ok"
            })
        };
        Ok(BifrostProxyResponse {
            status: 200,
            content_type: "application/json".into(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
        })
    }

    async fn health_check(&self) -> bool {
        true
    }
}

pub struct NoopFilebaseClient;
#[async_trait]
impl FilebaseEnginePort for NoopFilebaseClient {
    async fn sync_project(
        &self,
        _tenant_id: Uuid,
        _actor_id: Uuid,
        _project_id: Uuid,
        _name: &str,
        _description: &str,
        _dlp_defaults: &serde_json::Value,
        _archived: bool,
    ) -> DomainResult<()> {
        Ok(())
    }
    async fn revoke_tokens(&self, _payload: &RevocationPayload) -> DomainResult<()> {
        Ok(())
    }
    async fn health_check(&self) -> bool {
        true
    }
}

pub struct NoopAgentPlatformClient;
#[async_trait]
impl AgentPlatformPort for NoopAgentPlatformClient {
    async fn revoke_auth(&self, _payload: &RevocationPayload) -> DomainResult<()> {
        Ok(())
    }
    async fn health_check(&self) -> bool {
        true
    }
}

pub struct NoopMemoryEngineClient;
#[async_trait]
impl MemoryEnginePort for NoopMemoryEngineClient {
    async fn revoke_auth(&self, _payload: &RevocationPayload) -> DomainResult<()> {
        Ok(())
    }
    async fn health_check(&self) -> bool {
        true
    }
}

pub struct NoopExternalIdpClient;
#[async_trait]
impl ExternalIdpPort for NoopExternalIdpClient {
    async fn build_oidc_authorize_url(
        &self,
        provider: &IdpProvider,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
    ) -> DomainResult<String> {
        Ok(format!(
            "https://mock-idp.local/{}/authorize?redirect_uri={}&state={}&nonce={}",
            provider.slug,
            urlencoding::encode(redirect_uri),
            state,
            nonce
        ))
    }

    async fn exchange_oidc_code(
        &self,
        _provider: &IdpProvider,
        _secrets_json: &serde_json::Value,
        code: &str,
        _redirect_uri: &str,
    ) -> DomainResult<ExternalIdentityProfile> {
        Ok(ExternalIdentityProfile {
            external_sub: format!("mock-sub-{code}"),
            username: format!("sso_{code}"),
            email: Some(format!("{code}@example.com")),
            display_name: format!("SSO User {code}"),
            groups: vec!["engineering".into()],
        })
    }

    async fn authenticate_ldap(
        &self,
        _provider: &IdpProvider,
        _secrets_json: &serde_json::Value,
        username: &str,
        _password: &str,
    ) -> DomainResult<ExternalIdentityProfile> {
        Ok(ExternalIdentityProfile {
            external_sub: format!("uid={username},ou=people"),
            username: username.to_string(),
            email: Some(format!("{username}@example.com")),
            display_name: username.to_string(),
            groups: vec!["engineering".into()],
        })
    }
}
