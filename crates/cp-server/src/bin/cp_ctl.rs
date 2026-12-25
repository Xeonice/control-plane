use chrono::Utc;
use clap::{Parser, Subcommand};
use cp_app::{AppConfig, ControlPlaneApp, RequestContext};
use cp_connectors::{
    BifrostConnectorConfig, DownstreamClientConfig, HttpBifrostGateway, HttpExternalIdpClient,
    HttpFilebaseClient, NoopAgentPlatformClient, NoopBifrostGateway, NoopFilebaseClient,
    NoopMemoryEngineClient,
};
use cp_crypto::password::PasswordHasher;
use cp_crypto::vault::MasterKeyVault;
use cp_domain::governance_sync::{BifrostBinding, BifrostEntityKind, SyncStatus};
use cp_domain::ports::{BifrostGatewayPort, ControlPlaneStore, FilebaseEnginePort};
use cp_infra_pg::{InMemoryRevocationCache, PgStore};
use cp_worker::WorkerRunner;
use std::env;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "cp-ctl",
    about = "Control Plane Operations & Migration CLI (Bifrost adopt, JWKS rotate, reconcile, emergency reset)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect and adopt existing Bifrost OSS Virtual Keys into Control Plane governance
    Bifrost {
        #[command(subcommand)]
        action: BifrostAction,
    },
    /// Rotate the active Ed25519 JWKS signing key (retains previous key for 24h verification)
    RotateSigningKey,
    /// Immediately retire a verify_only Ed25519 signing key by kid (emergency revocation)
    RetireSigningKey {
        /// Key ID (`kid`) to remove from JWKS immediately
        kid: String,
        #[arg(long, default_value = "manual_emergency_retire")]
        reason: String,
    },
    /// Backfill-sync all existing projects to Filebase and Bifrost Teams (idempotent)
    SyncProjects,
    /// Run immediate anti-drift reconciliation against Bifrost
    Reconcile,
    /// Emergency password reset & lockout clear for a break-glass administrator
    EmergencyReset {
        #[arg(long, default_value = "admin")]
        username: String,
    },
}

#[derive(Subcommand)]
enum BifrostAction {
    /// Discover existing Virtual Keys on local Bifrost (:15000) and optionally register them in PG
    Adopt {
        #[arg(long, env = "BIFROST_ADMIN_URL", default_value = "http://127.0.0.1:15000")]
        bifrost_url: String,
        #[arg(long, env = "BIFROST_ADMIN_USER")]
        user: Option<String>,
        #[arg(long, env = "BIFROST_ADMIN_PASSWORD")]
        password: Option<String>,
        #[arg(long, env = "BIFROST_BRIDGE_SECRET")]
        bridge_secret: Option<String>,
        /// Persist adopted bindings into Control Plane PostgreSQL (dry-run by default)
        #[arg(long, default_value_t = false)]
        apply: bool,
    },
}

async fn connect_pg_app() -> Result<Arc<ControlPlaneApp>, Box<dyn std::error::Error>> {
    let db_url = env::var("DATABASE_URL")?;
    let kek = env::var("CP_MASTER_KEK")?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await?;
    cp_infra_pg::run_migrations(&pool).await?;
    let store: Arc<dyn ControlPlaneStore> = Arc::new(PgStore::new(pool));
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
    Ok(Arc::new(ControlPlaneApp::new(
        store,
        Arc::new(InMemoryRevocationCache::new()),
        bifrost,
        Arc::new(HttpExternalIdpClient::new()),
        MasterKeyVault::from_kek_str(&kek)?,
        PasswordHasher::default(),
        AppConfig::default(),
    )))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Bifrost {
            action:
                BifrostAction::Adopt {
                    bifrost_url,
                    user,
                    password,
                    bridge_secret,
                    apply,
                },
        } => {
            let gw = HttpBifrostGateway::new(BifrostConnectorConfig {
                admin_base_url: bifrost_url.clone(),
                basic_user: user,
                basic_password: password,
                bridge_secret,
                health_url: None,
            });
            let vks = gw.list_virtual_keys().await?;
            println!("Discovered {} Virtual Keys on {bifrost_url}:", vks.len());
            for vk in &vks {
                let kind = if vk.name.contains("cli") || vk.name.contains("personal") {
                    BifrostEntityKind::VkUserCli
                } else if vk.name.contains("sandbox") {
                    BifrostEntityKind::VkUserProject
                } else {
                    BifrostEntityKind::VkService
                };
                println!(
                    "  - id={} name={} active={} -> classified as {}",
                    vk.id,
                    vk.name,
                    vk.is_active,
                    kind.as_str()
                );
            }
            if apply {
                let app = connect_pg_app().await?;
                let now = Utc::now();
                let mut count = 0usize;
                for vk in vks {
                    let kind = if vk.name.contains("cli") || vk.name.contains("personal") {
                        BifrostEntityKind::VkUserCli
                    } else if vk.name.contains("sandbox") {
                        BifrostEntityKind::VkUserProject
                    } else {
                        BifrostEntityKind::VkService
                    };
                        let adopted_hash = cp_crypto::sha256_hex("adopted:initial");
                        let binding = BifrostBinding {
                        id: Uuid::new_v4(),
                        entity_kind: kind,
                        tenant_id: None,
                        project_id: None,
                        principal_id: None,
                        bifrost_object_id: vk.id,
                        bifrost_vk_value_enc: None,
                        bifrost_vk_prefix: vk.value.map(|v| v.chars().take(12).collect()),
                        is_active: vk.is_active,
                        desired_policy_hash: adopted_hash.clone(),
                        applied_policy_hash: Some(adopted_hash),
                        sync_status: SyncStatus::Synced,
                        last_error: None,
                        last_synced_at: Some(now),
                        rotated_at: None,
                        created_at: now,
                        updated_at: now,
                    };
                    app.store.upsert_bifrost_binding(&binding).await?;
                    count += 1;
                }
                println!("Adopted {count} Bifrost Virtual Keys into Control Plane database.");
            } else {
                println!("Dry-run complete. Re-run with --apply (with DATABASE_URL & CP_MASTER_KEK) to persist.");
            }
        }
        Commands::RotateSigningKey => {
            let app = connect_pg_app().await?;
            let ctx = RequestContext::system("cp-ctl-rotate-key");
            let key = app.rotate_signing_key(&ctx).await?;
            println!("Rotated active Ed25519 signing key -> kid={}", key.kid);
        }
        Commands::RetireSigningKey { kid, reason } => {
            let app = connect_pg_app().await?;
            let ctx = RequestContext::system("cp-ctl-retire-key");
            let key = app.retire_signing_key(&kid, &reason, &ctx).await?;
            println!(
                "Retired Ed25519 signing key kid={} (status={})",
                key.kid,
                key.status.as_str()
            );
        }
        Commands::SyncProjects => {
            let app = connect_pg_app().await?;
            let default_key = env::var("CP_SERVICE_KEY")
                .or_else(|_| env::var("INTERNAL_SERVICE_KEY"))
                .unwrap_or_else(|_| "dev-service-key".into());
            let mut filebase_key = default_key;
            if let Ok(raw) = env::var("CP_SERVICE_KEYS") {
                for pair in raw.split(',') {
                    let mut kv = pair.trim().splitn(2, ':');
                    if let (Some(svc), Some(k)) = (kv.next(), kv.next()) {
                        if svc.trim() == "filebase" && !k.trim().is_empty() {
                            filebase_key = k.trim().to_string();
                        }
                    }
                }
            }
            let filebase: Arc<dyn FilebaseEnginePort> = match env::var("FILEBASE_URL") {
                Ok(url) if !url.trim().is_empty() => Arc::new(HttpFilebaseClient::new(
                    DownstreamClientConfig {
                        base_url: url,
                        service_key: filebase_key,
                    },
                )),
                _ => Arc::new(NoopFilebaseClient),
            };
            let runner = WorkerRunner::new(
                app,
                filebase,
                Arc::new(NoopAgentPlatformClient),
                Arc::new(NoopMemoryEngineClient),
            );
            let summary = runner.sync_all_projects().await?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Commands::Reconcile => {
            let app = connect_pg_app().await?;
            let runner = WorkerRunner::new(
                app,
                Arc::new(NoopFilebaseClient),
                Arc::new(NoopAgentPlatformClient),
                Arc::new(NoopMemoryEngineClient),
            );
            let summary = runner.reconcile_bifrost_drift().await?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Commands::EmergencyReset { username } => {
            let app = connect_pg_app().await?;
            let principal = app
                .store
                .get_principal_by_username(&username)
                .await?
                .ok_or_else(|| format!("principal '{username}' not found"))?;
            let new_pw = cp_crypto::generate_bootstrap_password();
            let hash = app.password_hasher.hash_password(&new_pw)?;
            let mut cred = app
                .store
                .get_local_credential(principal.id)
                .await?
                .unwrap_or_else(|| {
                    cp_domain::identity::LocalCredential::new(principal.id, hash.clone(), true)
                });
            cred.password_hash = hash;
            cred.must_change_password = true;
            cred.failed_attempts = 0;
            cred.locked_until = None;
            cred.mfa_enabled = false;
            cred.updated_at = Utc::now();
            app.store.upsert_local_credential(&cred).await?;
            println!("Emergency reset complete for '{username}'.");
            println!("Temporary password (must change on login): {new_pw}");
        }
    }
    Ok(())
}
