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
use cp_infra_pg::{InMemoryRevocationCache, InMemoryStore, PgStore, RedisRevocationCache};
use cp_server::{build_router, AppState, ServerConfig};
use cp_worker::WorkerRunner;
use std::sync::Arc;
use tokio::sync::watch;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,cp_server=debug,cp_worker=info".into()),
        )
        .init();

    let cfg = ServerConfig::from_env();
    tracing::info!(
        listen_addr = %cfg.listen_addr,
        store_mode = %cfg.store_mode,
        env_label = %cfg.env_label,
        embed_worker = cfg.embed_worker,
        "starting control-plane server"
    );

    let store: Arc<dyn ControlPlaneStore> = if cfg.store_mode == "postgres" {
        let db_url = cfg
            .database_url
            .as_deref()
            .ok_or("DATABASE_URL is required when STORE_MODE=postgres")?;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(20)
            .connect(db_url)
            .await?;
        cp_infra_pg::run_migrations(&pool).await?;
        Arc::new(PgStore::new(pool))
    } else {
        tracing::warn!("running in STORE_MODE=memory (non-persistent dev/demo mode)");
        Arc::new(InMemoryStore::new())
    };

    let revocation_cache: Arc<dyn RevocationCachePort> = match &cfg.redis_url {
        Some(url) => Arc::new(RedisRevocationCache::connect(url).await?),
        None => Arc::new(InMemoryRevocationCache::new()),
    };

    let bifrost: Arc<dyn BifrostGatewayPort> = match &cfg.bifrost_admin_url {
        Some(url) => Arc::new(HttpBifrostGateway::new(BifrostConnectorConfig {
            admin_base_url: url.clone(),
            basic_user: cfg.bifrost_admin_user.clone(),
            basic_password: cfg.bifrost_admin_password.clone(),
            bridge_secret: cfg.bifrost_bridge_secret.clone(),
            health_url: cfg.bifrost_health_url.clone(),
        })),
        None => Arc::new(NoopBifrostGateway::default()),
    };

    let filebase_key = cfg
        .service_keys
        .get("filebase")
        .cloned()
        .unwrap_or_else(|| cfg.internal_service_key.clone());
    let agent_key = cfg
        .service_keys
        .get("agent-platform")
        .or_else(|| cfg.service_keys.get("agent-hub"))
        .cloned()
        .unwrap_or_else(|| cfg.internal_service_key.clone());
    let mem0_key = cfg
        .service_keys
        .get("mem0")
        .cloned()
        .unwrap_or_else(|| cfg.internal_service_key.clone());

    let filebase: Arc<dyn FilebaseEnginePort> = match &cfg.filebase_url {
        Some(url) => Arc::new(HttpFilebaseClient::new(DownstreamClientConfig {
            base_url: url.clone(),
            service_key: filebase_key,
        })),
        None => Arc::new(NoopFilebaseClient),
    };
    let agent_platform: Arc<dyn AgentPlatformPort> = match &cfg.agent_platform_url {
        Some(url) => Arc::new(HttpAgentPlatformClient::new(DownstreamClientConfig {
            base_url: url.clone(),
            service_key: agent_key,
        })),
        None => Arc::new(NoopAgentPlatformClient),
    };
    let memory: Arc<dyn MemoryEnginePort> = match &cfg.mem0_url {
        Some(url) => Arc::new(HttpMemoryEngineClient::new(DownstreamClientConfig {
            base_url: url.clone(),
            service_key: mem0_key,
        })),
        None => Arc::new(NoopMemoryEngineClient),
    };

    let vault = MasterKeyVault::from_kek_str(&cfg.master_kek)?;
    let mut app_cfg = AppConfig::default();
    app_cfg.bootstrap_admin_username = cfg.bootstrap_admin_username.clone();
    app_cfg.bootstrap_admin_password = cfg.bootstrap_admin_password.clone();

    let hasher = if cfg.store_mode == "memory" {
        PasswordHasher::fast_for_tests()
    } else {
        PasswordHasher::default()
    };

    let app = Arc::new(ControlPlaneApp::new(
        store,
        revocation_cache,
        bifrost,
        Arc::new(HttpExternalIdpClient::new()),
        vault,
        hasher,
        app_cfg,
    ));

    let report = app.bootstrap_if_empty().await?;
    if let Some(pw) = &report.generated_once_password {
        println!("\n======================================================================");
        println!("  CONTROL PLANE BOOTSTRAP ADMIN CREDENTIALS (SHOWN ONCE ONLY)");
        println!("  Username : {}", report.admin_username);
        println!("  Password : {pw}");
        println!("  Note     : You will be prompted to change password after sign-in.");
        println!("======================================================================\n");
    } else if report.created_admin {
        tracing::info!(
            username = %report.admin_username,
            "bootstrap admin initialized using configured password"
        );
    }

    let worker = Arc::new(WorkerRunner::new(
        app.clone(),
        filebase,
        agent_platform,
        memory,
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let worker_handle = if cfg.embed_worker {
        Some(tokio::spawn(worker.clone().run_forever(shutdown_rx)))
    } else {
        None
    };

    let listen_addr = cfg.listen_addr.clone();
    let state = Arc::new(AppState {
        app,
        worker,
        internal_service_key: cfg.internal_service_key.clone(),
        env_label: cfg.env_label.clone(),
        config: cfg,
    });

    let router = build_router(state);
    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    tracing::info!("control-plane listening on http://{listen_addr}");

    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("received SIGINT, draining server...");
        })
        .await?;

    let _ = shutdown_tx.send(true);
    if let Some(h) = worker_handle {
        let _ = h.await;
    }
    Ok(())
}
