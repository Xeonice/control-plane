use std::collections::HashMap;
use std::env;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen_addr: String,
    pub store_mode: String, // "postgres" | "memory"
    pub database_url: Option<String>,
    pub redis_url: Option<String>,
    pub master_kek: String,
    pub internal_service_key: String,
    /// Per-service isolated keys parsed from `CP_SERVICE_KEYS="agent-platform:k1,filebase:k2,mem0:k3,egress:k4"`.
    pub service_keys: HashMap<String, String>,
    pub env_label: String,
    pub embed_worker: bool,
    pub bootstrap_admin_username: String,
    pub bootstrap_admin_password: Option<String>,
    pub bifrost_admin_url: Option<String>,
    pub bifrost_admin_user: Option<String>,
    pub bifrost_admin_password: Option<String>,
    pub bifrost_bridge_secret: Option<String>,
    pub bifrost_health_url: Option<String>,
    pub filebase_url: Option<String>,
    pub agent_platform_url: Option<String>,
    pub mem0_url: Option<String>,
    pub cors_origins: Vec<String>,
}

impl ServerConfig {
    pub fn from_env() -> Self {
        let database_url = env::var("DATABASE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let store_mode = env::var("STORE_MODE").unwrap_or_else(|_| {
            if database_url.is_some() {
                "postgres".into()
            } else {
                "memory".into()
            }
        });
        let embed_worker = env::var("EMBED_WORKER")
            .map(|v| matches!(v.as_str(), "1" | "true" | "yes" | "TRUE"))
            .unwrap_or(true);
        let cors_origins = env::var("CORS_ORIGINS")
            .unwrap_or_else(|_| {
                "http://localhost:5173,http://127.0.0.1:5173,http://127.0.0.1:8400,http://localhost:8400".into()
            })
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let internal_service_key = env::var("CP_SERVICE_KEY")
            .or_else(|_| env::var("INTERNAL_SERVICE_KEY"))
            .unwrap_or_else(|_| "dev-internal-service-key".into());

        let mut service_keys = HashMap::new();
        if let Ok(raw) = env::var("CP_SERVICE_KEYS") {
            for pair in raw.split(',') {
                let mut kv = pair.trim().splitn(2, ':');
                if let (Some(svc), Some(key)) = (kv.next(), kv.next()) {
                    let s = svc.trim();
                    let k = key.trim();
                    if !s.is_empty() && !k.is_empty() {
                        service_keys.insert(s.to_string(), k.to_string());
                    }
                }
            }
        }

        Self {
            listen_addr: env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:8400".into()),
            store_mode,
            database_url,
            redis_url: env::var("REDIS_URL").ok().filter(|s| !s.trim().is_empty()),
            master_kek: env::var("CP_MASTER_KEK")
                .unwrap_or_else(|_| "dev-insecure-master-kek-change-in-production".into()),
            internal_service_key,
            service_keys,
            env_label: env::var("CP_ENV_LABEL").unwrap_or_else(|_| "LOCAL".into()),
            embed_worker,
            bootstrap_admin_username: env::var("CP_BOOTSTRAP_ADMIN_USERNAME")
                .unwrap_or_else(|_| "admin".into()),
            bootstrap_admin_password: env::var("CP_BOOTSTRAP_ADMIN_PASSWORD")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            bifrost_admin_url: env::var("BIFROST_ADMIN_URL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            bifrost_admin_user: env::var("BIFROST_ADMIN_USER").ok(),
            bifrost_admin_password: env::var("BIFROST_ADMIN_PASSWORD").ok(),
            bifrost_bridge_secret: env::var("CP_BIFROST_BRIDGE_SECRET")
                .or_else(|_| env::var("BIFROST_BRIDGE_SECRET"))
                .ok(),
            bifrost_health_url: env::var("BIFROST_HEALTH_URL").ok(),
            filebase_url: env::var("FILEBASE_URL").ok().filter(|s| !s.trim().is_empty()),
            agent_platform_url: env::var("AGENT_PLATFORM_URL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            mem0_url: env::var("MEM0_URL").ok().filter(|s| !s.trim().is_empty()),
            cors_origins,
        }
    }
}
