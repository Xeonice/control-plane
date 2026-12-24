use async_trait::async_trait;
use base64::Engine;
use cp_domain::error::{DomainError, DomainResult};
use cp_domain::governance_sync::CompiledBifrostVkPayload;
use cp_domain::ports::{BifrostGatewayPort, BifrostProxyResponse, BifrostRemoteVk};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, SET_COOKIE};
use reqwest::{Client, Method, Response};
use serde_json::Value;
use std::time::Duration;
use tokio::sync::RwLock;

#[derive(Debug, Clone)]
pub struct BifrostConnectorConfig {
    pub admin_base_url: String,
    pub basic_user: Option<String>,
    pub basic_password: Option<String>,
    pub bridge_secret: Option<String>,
    pub health_url: Option<String>,
}

#[derive(Debug, Clone)]
enum CachedSessionAuth {
    Bearer(String),
    Cookie(String),
    BasicFallback,
}

pub struct HttpBifrostGateway {
    cfg: BifrostConnectorConfig,
    client: Client,
    session_auth: RwLock<Option<CachedSessionAuth>>,
}

impl HttpBifrostGateway {
    pub fn new(cfg: BifrostConnectorConfig) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(12))
            .build()
            .expect("build reqwest client");
        Self {
            cfg,
            client,
            session_auth: RwLock::new(None),
        }
    }

    fn url(&self, path: &str) -> String {
        let base = self.cfg.admin_base_url.trim_end_matches('/');
        if path.starts_with('/') {
            format!("{base}{path}")
        } else {
            format!("{base}/{path}")
        }
    }

    /// Authenticates against Bifrost OSS v2.9.1 `POST /api/session/login` (`auth_type: "password"`),
    /// caching the returned Bearer/Cookie session token and falling back cleanly to Basic Auth
    /// only if `/api/session/login` returns 404/405.
    async fn ensure_session_auth(&self, force_refresh: bool) -> Option<CachedSessionAuth> {
        if !force_refresh {
            if let Some(cached) = self.session_auth.read().await.clone() {
                return Some(cached);
            }
        }
        let (Some(u), Some(p)) = (&self.cfg.basic_user, &self.cfg.basic_password) else {
            return None;
        };

        let mut login_req = self
            .client
            .post(self.url("/api/session/login"))
            .json(&serde_json::json!({ "username": u, "password": p }));
        if let Some(secret) = &self.cfg.bridge_secret {
            if !secret.is_empty() {
                login_req = login_req.header("X-CP-Bifrost-Bridge", secret);
            }
        }

        let resolved = match login_req.send().await {
            Ok(resp) if resp.status().is_success() => {
                let cookie_hdr = resp
                    .headers()
                    .get(SET_COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.split(';').next())
                    .map(str::to_string);
                let json = resp.json::<Value>().await.ok();
                let bearer = json.as_ref().and_then(|v| {
                    v.get("token")
                        .or_else(|| v.get("session_token"))
                        .or_else(|| v.get("access_token"))
                        .and_then(|t| t.as_str())
                        .map(str::to_string)
                });
                if let Some(tok) = bearer {
                    CachedSessionAuth::Bearer(tok)
                } else if let Some(ck) = cookie_hdr {
                    CachedSessionAuth::Cookie(ck)
                } else {
                    CachedSessionAuth::BasicFallback
                }
            }
            Ok(resp) if matches!(resp.status().as_u16(), 404 | 405) => {
                CachedSessionAuth::BasicFallback
            }
            _ => CachedSessionAuth::BasicFallback,
        };

        *self.session_auth.write().await = Some(resolved.clone());
        Some(resolved)
    }

    fn apply_headers(
        &self,
        mut req: reqwest::RequestBuilder,
        auth: Option<&CachedSessionAuth>,
    ) -> reqwest::RequestBuilder {
        if let Some(secret) = &self.cfg.bridge_secret {
            if !secret.is_empty() {
                req = req.header("X-CP-Bifrost-Bridge", secret);
            }
        }
        match auth {
            Some(CachedSessionAuth::Bearer(tok)) => {
                req = req.header(AUTHORIZATION, format!("Bearer {tok}"));
            }
            Some(CachedSessionAuth::Cookie(ck)) => {
                req = req.header(COOKIE, ck);
            }
            Some(CachedSessionAuth::BasicFallback) => {
                if let (Some(u), Some(p)) = (&self.cfg.basic_user, &self.cfg.basic_password) {
                    let encoded =
                        base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                    req = req.header(AUTHORIZATION, format!("Basic {encoded}"));
                }
            }
            None => {}
        }
        req
    }

    async fn send_authed(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
    ) -> Result<Response, reqwest::Error> {
        let auth = self.ensure_session_auth(false).await;
        let build = |a: Option<&CachedSessionAuth>| {
            let mut r = self.apply_headers(
                self.client.request(method.clone(), self.url(path_and_query)),
                a,
            );
            if let Some(ct) = content_type {
                r = r.header(CONTENT_TYPE, ct);
            }
            if let Some(ref b) = body {
                r = r.body(b.clone());
            }
            r
        };

        let resp = build(auth.as_ref()).send().await?;
        if resp.status().as_u16() == 401 && self.cfg.basic_user.is_some() {
            let refreshed = self.ensure_session_auth(true).await;
            return build(refreshed.as_ref()).send().await;
        }
        Ok(resp)
    }

    fn parse_remote_vk(val: &Value) -> Option<BifrostRemoteVk> {
        let obj = val.get("virtual_key").unwrap_or(val);
        let id = obj.get("id")?.as_str()?.to_string();
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let value = obj.get("value").and_then(|v| v.as_str()).map(str::to_string);
        let is_active = obj
            .get("is_active")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let team_id = obj
            .get("team_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let customer_id = obj
            .get("customer_id")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        Some(BifrostRemoteVk {
            id,
            name,
            value,
            is_active,
            team_id,
            customer_id,
        })
    }
}

#[async_trait]
impl BifrostGatewayPort for HttpBifrostGateway {
    async fn ensure_customer(&self, name: &str, budget_usd: f64) -> DomainResult<String> {
        let list_res = self
            .send_authed(Method::GET, "/api/governance/customers", None, None)
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("bifrost list customers: {e}")))?;

        if list_res.status().is_success() {
            if let Ok(json) = list_res.json::<Value>().await {
                let items = json
                    .get("customers")
                    .and_then(|v| v.as_array())
                    .or_else(|| json.as_array());
                if let Some(arr) = items {
                    for c in arr {
                        if c.get("name").and_then(|v| v.as_str()) == Some(name) {
                            if let Some(id) = c.get("id").and_then(|v| v.as_str()) {
                                return Ok(id.to_string());
                            }
                        }
                    }
                }
            }
        }

        // Per v1.1 D-P1-1: never send `metadata` on Customer (column does not exist in Bifrost SQLite)
        let body = serde_json::to_vec(&serde_json::json!({
            "name": name,
            "budget": {
                "max_limit": budget_usd,
                "reset_duration": "1M"
            }
        }))
        .unwrap_or_default();
        let create_res = self
            .send_authed(
                Method::POST,
                "/api/governance/customers",
                Some(body),
                Some("application/json"),
            )
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("bifrost create customer: {e}")))?;

        if !create_res.status().is_success() {
            let status = create_res.status();
            let txt = create_res.text().await.unwrap_or_default();
            return Err(DomainError::ServiceUnavailable(format!(
                "bifrost create customer failed ({status}): {txt}"
            )));
        }
        let json: Value = create_res
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("parse customer response: {e}")))?;
        json.get("customer")
            .and_then(|c| c.get("id"))
            .or_else(|| json.get("id"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| DomainError::Internal("bifrost customer response missing id".into()))
    }

    async fn ensure_team(
        &self,
        name: &str,
        customer_id: &str,
        budget_usd: Option<f64>,
    ) -> DomainResult<String> {
        let list_res = self
            .send_authed(Method::GET, "/api/governance/teams", None, None)
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("bifrost list teams: {e}")))?;

        if list_res.status().is_success() {
            if let Ok(json) = list_res.json::<Value>().await {
                let items = json
                    .get("teams")
                    .and_then(|v| v.as_array())
                    .or_else(|| json.as_array());
                if let Some(arr) = items {
                    for t in arr {
                        if t.get("name").and_then(|v| v.as_str()) == Some(name) {
                            if let Some(id) = t.get("id").and_then(|v| v.as_str()) {
                                return Ok(id.to_string());
                            }
                        }
                    }
                }
            }
        }

        // Per v1.1 D-P1-1: never send `metadata` on Team
        let mut body_val = serde_json::json!({
            "name": name,
            "customer_id": customer_id,
        });
        if let Some(b) = budget_usd {
            body_val["budget"] = serde_json::json!({
                "max_limit": b,
                "reset_duration": "1M"
            });
        }
        let create_res = self
            .send_authed(
                Method::POST,
                "/api/governance/teams",
                Some(serde_json::to_vec(&body_val).unwrap_or_default()),
                Some("application/json"),
            )
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("bifrost create team: {e}")))?;

        if !create_res.status().is_success() {
            let status = create_res.status();
            let txt = create_res.text().await.unwrap_or_default();
            return Err(DomainError::ServiceUnavailable(format!(
                "bifrost create team failed ({status}): {txt}"
            )));
        }
        let json: Value = create_res
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("parse team response: {e}")))?;
        json.get("team")
            .and_then(|t| t.get("id"))
            .or_else(|| json.get("id"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| DomainError::Internal("bifrost team response missing id".into()))
    }

    async fn create_virtual_key(
        &self,
        payload: &CompiledBifrostVkPayload,
    ) -> DomainResult<BifrostRemoteVk> {
        let body = serde_json::to_vec(payload).unwrap_or_default();
        let res = self
            .send_authed(
                Method::POST,
                "/api/governance/virtual-keys",
                Some(body),
                Some("application/json"),
            )
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("bifrost create vk: {e}")))?;
        if !res.status().is_success() {
            let status = res.status();
            let txt = res.text().await.unwrap_or_default();
            return Err(DomainError::ServiceUnavailable(format!(
                "bifrost create vk failed ({status}): {txt}"
            )));
        }
        let val: Value = res
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("parse create vk: {e}")))?;
        Self::parse_remote_vk(&val)
            .ok_or_else(|| DomainError::Internal(format!("unexpected bifrost vk response: {val}")))
    }

    async fn update_virtual_key(
        &self,
        vk_id: &str,
        payload: &CompiledBifrostVkPayload,
    ) -> DomainResult<()> {
        let body = serde_json::to_vec(payload).unwrap_or_default();
        let res = self
            .send_authed(
                Method::PUT,
                &format!("/api/governance/virtual-keys/{vk_id}"),
                Some(body),
                Some("application/json"),
            )
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("bifrost update vk: {e}")))?;
        if !res.status().is_success() {
            let status = res.status();
            let txt = res.text().await.unwrap_or_default();
            return Err(DomainError::ServiceUnavailable(format!(
                "bifrost update vk failed ({status}): {txt}"
            )));
        }
        Ok(())
    }

    async fn set_virtual_key_active(&self, vk_id: &str, is_active: bool) -> DomainResult<()> {
        let body = serde_json::to_vec(&serde_json::json!({ "is_active": is_active })).unwrap_or_default();
        let res = self
            .send_authed(
                Method::PUT,
                &format!("/api/governance/virtual-keys/{vk_id}"),
                Some(body),
                Some("application/json"),
            )
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("bifrost toggle vk: {e}")))?;
        if !res.status().is_success() {
            let status = res.status();
            let txt = res.text().await.unwrap_or_default();
            return Err(DomainError::ServiceUnavailable(format!(
                "bifrost toggle vk failed ({status}): {txt}"
            )));
        }
        Ok(())
    }

    async fn list_virtual_keys(&self) -> DomainResult<Vec<BifrostRemoteVk>> {
        let res = self
            .send_authed(Method::GET, "/api/governance/virtual-keys", None, None)
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("bifrost list vks: {e}")))?;
        if !res.status().is_success() {
            let status = res.status();
            let txt = res.text().await.unwrap_or_default();
            return Err(DomainError::ServiceUnavailable(format!(
                "bifrost list vks failed ({status}): {txt}"
            )));
        }
        let val: Value = res
            .json()
            .await
            .map_err(|e| DomainError::Internal(format!("parse list vks: {e}")))?;
        let arr = val
            .get("virtual_keys")
            .and_then(|v| v.as_array())
            .or_else(|| val.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(arr.iter().filter_map(Self::parse_remote_vk).collect())
    }

    async fn proxy_admin_request(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
    ) -> DomainResult<BifrostProxyResponse> {
        let m = Method::from_bytes(method.as_bytes())
            .map_err(|e| DomainError::Validation(format!("invalid http method: {e}")))?;
        let res = self
            .send_authed(m, path_and_query, body, content_type)
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("bifrost admin proxy: {e}")))?;
        let status = res.status().as_u16();
        let ct = res
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();
        let bytes = res
            .bytes()
            .await
            .map_err(|e| DomainError::ServiceUnavailable(format!("bifrost proxy body: {e}")))?;
        Ok(BifrostProxyResponse {
            status,
            content_type: ct,
            body: bytes.to_vec(),
        })
    }

    async fn health_check(&self) -> bool {
        // Per v1.1 P0-5: probe unauthenticated `/health` (or configured `:15021/healthz/ready`)
        let url = self
            .cfg
            .health_url
            .clone()
            .unwrap_or_else(|| self.url("/health"));
        let mut req = self.client.get(url);
        if let Some(secret) = &self.cfg.bridge_secret {
            if !secret.is_empty() {
                req = req.header("X-CP-Bifrost-Bridge", secret);
            }
        }
        req.send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }
}
