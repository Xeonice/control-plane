use async_trait::async_trait;
use cp_domain::error::{DomainError, DomainResult};
use cp_domain::identity::IdpProvider;
use cp_domain::ports::{ExternalIdentityProfile, ExternalIdpPort};
use reqwest::Client;
use serde_json::Value;
use std::time::Duration;

pub struct HttpExternalIdpClient {
    client: Client,
}

impl Default for HttpExternalIdpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpExternalIdpClient {
    pub fn new() -> Self {
        Self {
            client: Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("build reqwest client"),
        }
    }

    async fn discover_endpoints(&self, cfg: &Value) -> DomainResult<(String, String, String)> {
        if let (Some(auth), Some(token), Some(userinfo)) = (
            cfg.get("authorization_endpoint").and_then(|v| v.as_str()),
            cfg.get("token_endpoint").and_then(|v| v.as_str()),
            cfg.get("userinfo_endpoint").and_then(|v| v.as_str()),
        ) {
            return Ok((auth.to_string(), token.to_string(), userinfo.to_string()));
        }
        let issuer = cfg
            .get("issuer_url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::Validation("idp config missing issuer_url".into()))?;
        let disc_url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
        let doc: Value = self
            .client
            .get(&disc_url)
            .send()
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("oidc discovery failed: {e}")))?
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("oidc discovery json: {e}")))?;

        let auth = doc
            .get("authorization_endpoint")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::Internal("discovery missing authorization_endpoint".into()))?;
        let token = doc
            .get("token_endpoint")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::Internal("discovery missing token_endpoint".into()))?;
        let userinfo = doc
            .get("userinfo_endpoint")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::Internal("discovery missing userinfo_endpoint".into()))?;
        Ok((auth.to_string(), token.to_string(), userinfo.to_string()))
    }
}

#[async_trait]
impl ExternalIdpPort for HttpExternalIdpClient {
    async fn build_oidc_authorize_url(
        &self,
        provider: &IdpProvider,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
    ) -> DomainResult<String> {
        let (auth_ep, _, _) = self.discover_endpoints(&provider.config_json).await?;
        let client_id = provider
            .config_json
            .get("client_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::Validation("idp config missing client_id".into()))?;
        let scopes = provider
            .config_json
            .get("scopes")
            .and_then(|v| v.as_str())
            .unwrap_or("openid profile email groups");

        Ok(format!(
            "{auth_ep}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}",
            urlencoding::encode(client_id),
            urlencoding::encode(redirect_uri),
            urlencoding::encode(scopes),
            urlencoding::encode(state),
            urlencoding::encode(nonce),
        ))
    }

    async fn exchange_oidc_code(
        &self,
        provider: &IdpProvider,
        secrets_json: &Value,
        code: &str,
        redirect_uri: &str,
    ) -> DomainResult<ExternalIdentityProfile> {
        let (_, token_ep, userinfo_ep) = self.discover_endpoints(&provider.config_json).await?;
        let client_id = provider
            .config_json
            .get("client_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::Validation("idp config missing client_id".into()))?;
        let client_secret = secrets_json
            .get("client_secret")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let token_res = self
            .client
            .post(&token_ep)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("client_id", client_id),
                ("client_secret", client_secret),
            ])
            .send()
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("oidc token exchange: {e}")))?;

        if !token_res.status().is_success() {
            let txt = token_res.text().await.unwrap_or_default();
            return Err(DomainError::Unauthorized(format!(
                "oidc token exchange rejected: {txt}"
            )));
        }
        let token_json: Value = token_res
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("oidc token json: {e}")))?;
        let access_token = token_json
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::Unauthorized("oidc response missing access_token".into()))?;

        let user_json: Value = self
            .client
            .get(&userinfo_ep)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("oidc userinfo: {e}")))?
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("oidc userinfo json: {e}")))?;

        let external_sub = user_json
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DomainError::Unauthorized("userinfo missing sub".into()))?
            .to_string();
        let email = user_json
            .get("email")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let raw_username = user_json
            .get("preferred_username")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| email.as_ref().and_then(|e| e.split('@').next().map(str::to_string)))
            .unwrap_or_else(|| format!("sso_{}", &external_sub[..external_sub.len().min(12)]));
        let username: String = raw_username
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .collect();
        let display_name = user_json
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(&username)
            .to_string();

        let groups_claim = provider
            .config_json
            .get("groups_claim")
            .and_then(|v| v.as_str())
            .unwrap_or("groups");
        let groups = user_json
            .get(groups_claim)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|g| g.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        Ok(ExternalIdentityProfile {
            external_sub,
            username,
            email,
            display_name,
            groups,
        })
    }

    async fn authenticate_ldap(
        &self,
        provider: &IdpProvider,
        secrets_json: &Value,
        username: &str,
        password: &str,
    ) -> DomainResult<ExternalIdentityProfile> {
        let Some(bridge_url) = provider
            .config_json
            .get("ldap_bridge_url")
            .and_then(|v| v.as_str())
        else {
            return Err(DomainError::ServiceUnavailable(
                "LDAP provider requires 'ldap_bridge_url' in config_json".into(),
            ));
        };
        let bind_secret = secrets_json
            .get("bind_password")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let res = self
            .client
            .post(bridge_url)
            .header("X-LDAP-Bridge-Secret", bind_secret)
            .json(&serde_json::json!({
                "username": username,
                "password": password,
                "base_dn": provider.config_json.get("base_dn"),
            }))
            .send()
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("ldap bridge: {e}")))?;
        if !res.status().is_success() {
            return Err(DomainError::Unauthorized(
                "LDAP credentials rejected".into(),
            ));
        }
        res.json::<ExternalIdentityProfile>()
            .await
            .map_err(|e| DomainError::Internal(format!("ldap profile json: {e}")))
    }
}
