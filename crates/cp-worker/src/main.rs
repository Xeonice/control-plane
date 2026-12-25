use cp_app::{AppConfig, ControlPlaneApp};
use cp_connectors::{
    BifrostConnectorConfig, DownstreamClientConfig, HttpAgentPlatformClient, HttpBifrostGateway,
    HttpExternalIdpClient, HttpFilebaseClient, HttpMemoryEngineClient, NoopAgentPlatformClient,
    NoopBifrostGateway, NoopFilebaseClient, NoopMemoryEngineClient,
};
use cp_crypto::password::PasswordHasher;
use cp_crypto::vault::MasterKeyVault;
use cp_domain::ports::{
    AgentPlatformPort, BifrostGatewayPort, ControlPlaneStore, FilebaseEnginePort, MemoryEnginePort,
    RevocationCachePort,
};
use cp_infra_pg::{InMemoryRevocationCache, PgStore, RedisRevocationCache};
use cp_worker::WorkerRunner;
use std::env;
use std::sync::Arc;
use tokio::sync::watch;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,cp_worker=debug".into()),
        )
        .init();

    let db_url = env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://cp:cp@127.0.0.1:5432/control_plane".into());
    let master_kek = env::var("CP_MASTER_KEK")
        .unwrap_or_else(|_| "dev-insecure-master-kek-change-in-production".into());

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(10)
        .connect(&db_url)
        .await?;
    cp_infra_pg::run_migrations(&pool).await?;
    let store: Arc<dyn ControlPlaneStore> = Arc::new(PgStore::new(pool));

    let cache: Arc<dyn RevocationCachePort> = match env::var("REDIS_URL") {
        Ok(url) if !url.trim().is_empty() => {
            Arc::new(RedisRevocationCache::connect(&url).await?)
        }
        _ => Arc::new(InMemoryRevocationCache::new()),
    };

    let bifrost: Arc<dyn BifrostGatewayPort> = match env::var("BIFROST_ADMIN_URL") {
        Ok(url) if !url.trim().is_empty() => Arc::new(HttpBifrostGateway::new(
            BifrostConnectorConfig {
                admin_base_url: url,
                basic_user: env::var("BIFROST_ADMIN_USER").ok(),
                basic_password: env::var("BIFROST_ADMIN_PASSWORD").ok(),
                bridge_secret: env::var("CP_BIFROST_BRIDGE_SECRET")
                    .or_else(|_| env::var("BIFROST_BRIDGE_SECRET"))
                    .ok(),
                health_url: env::var("BIFROST_HEALTH_URL").ok(),
            },
        )),
        _ => Arc::new(NoopBifrostGateway::default()),
    };

    let service_key = env::var("CP_SERVICE_KEY")
        .or_else(|_| env::var("INTERNAL_SERVICE_KEY"))
        .unwrap_or_else(|_| "dev-service-key".into());
    let mut service_keys = std::collections::HashMap::new();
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
    let filebase_key = service_keys
        .get("filebase")
        .cloned()
        .unwrap_or_else(|| service_key.clone());
    let agent_key = service_keys
        .get("agent-platform")
        .or_else(|| service_keys.get("agent-hub"))
        .cloned()
        .unwrap_or_else(|| service_key.clone());
    let mem0_key = service_keys
        .get("mem0")
        .cloned()
        .unwrap_or_else(|| service_key.clone());

    let filebase: Arc<dyn FilebaseEnginePort> = match env::var("FILEBASE_URL") {
        Ok(url) if !url.trim().is_empty() => Arc::new(HttpFilebaseClient::new(
            DownstreamClientConfig {
                base_url: url,
                service_key: filebase_key,
            },
        )),
        _ => Arc::new(NoopFilebaseClient),
    };
    let agent_platform: Arc<dyn AgentPlatformPort> = match env::var("AGENT_PLATFORM_URL") {
        Ok(url) if !url.trim().is_empty() => Arc::new(HttpAgentPlatformClient::new(
            DownstreamClientConfig {
                base_url: url,
                service_key: agent_key,
            },
        )),
        _ => Arc::new(NoopAgentPlatformClient),
    };
    let memory: Arc<dyn MemoryEnginePort> = match env::var("MEM0_URL") {
        Ok(url) if !url.trim().is_empty() => Arc::new(HttpMemoryEngineClient::new(
            DownstreamClientConfig {
                base_url: url,
                service_key: mem0_key,
            },
        )),
        _ => Arc::new(NoopMemoryEngineClient),
    };

    let vault = MasterKeyVault::from_kek_str(&master_kek)?;
    let app = Arc::new(ControlPlaneApp::new(
        store,
        cache,
        bifrost,
        Arc::new(HttpExternalIdpClient::new()),
        vault,
        PasswordHasher::default(),
        AppConfig::default(),
    ));

    let runner = Arc::new(WorkerRunner::new(app, filebase, agent_platform, memory));
    let (tx, rx) = watch::channel(false);
    let handle = tokio::spawn(runner.run_forever(rx));

    tokio::signal::ctrl_c().await?;
    let _ = tx.send(true);
    let _ = handle.await;
    Ok(())
}
