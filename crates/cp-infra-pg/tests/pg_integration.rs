use chrono::Utc;
use cp_domain::audit::{ActorKind, AuditOutcome, AuditQuery, AuditRecord};
use cp_domain::authorization::{builtin_system_roles, BindingEffect, RoleBinding, ScopeRef};
use cp_domain::governance_sync::OutboxMessage;
use cp_domain::identity::{Principal, PrincipalKind};
use cp_domain::organization::{Project, Tenant, TenantQuotas};
use cp_domain::ports::ControlPlaneStore;
use cp_infra_pg::{run_migrations, PgStore};
use sqlx::Row;
use uuid::Uuid;

#[tokio::test]
async fn real_postgres_16_migration_15_tables_outbox_and_partitioned_audit() {
    let Ok(db_url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping live PostgreSQL 16 integration test");
        return;
    };

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await
        .expect("connect to postgres 16");

    run_migrations(&pool).await.expect("run 0001_init.sql");

    // Verify all 15 core tables exist
    let expected_tables = [
        "principals",
        "local_credentials",
        "idp_providers",
        "idp_links",
        "auth_sessions",
        "access_tokens",
        "tenants",
        "projects",
        "roles",
        "policy_profiles",
        "role_bindings",
        "signing_keys",
        "bifrost_bindings",
        "outbox_events",
        "audit_events",
    ];
    for tbl in expected_tables {
        let row = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = $1)",
        )
        .bind(tbl)
        .fetch_one(&pool)
        .await
        .unwrap();
        let exists: bool = row.get(0);
        assert!(exists, "expected table '{tbl}' to exist in PostgreSQL 16");
    }

    let store = PgStore::new(pool);
    store.ensure_audit_partitions().await.unwrap();

    // Seed system roles & verify Tenant -> Project -> Principal -> RoleBinding -> Outbox -> Audit
    let roles = builtin_system_roles();
    let super_role = roles
        .iter()
        .find(|r| r.slug == "platform_super_admin")
        .unwrap()
        .clone();
    for r in &roles {
        store.upsert_role(r).await.unwrap();
    }

    let tenant = Tenant::new("pg-acme", "PG Acme Corp", TenantQuotas::default(), None).unwrap();
    store.create_tenant(&tenant).await.unwrap();
    let fetched_t = store.get_tenant_by_slug("pg-acme").await.unwrap().unwrap();
    assert_eq!(fetched_t.id, tenant.id);

    let proj = Project::new(tenant.id, "pg-alpha", "PG Alpha", "Test", None, None, None).unwrap();
    store.create_project(&proj).await.unwrap();
    assert_eq!(store.list_projects(Some(tenant.id)).await.unwrap().len(), 1);

    let admin = Principal::new(
        PrincipalKind::Human,
        "pg_admin",
        Some("admin@pg.local".into()),
        "PG Admin",
        Some(tenant.id),
    )
    .unwrap();
    store.create_principal(&admin).await.unwrap();

    let binding = RoleBinding::new(
        admin.id,
        &super_role,
        ScopeRef::Platform,
        BindingEffect::Allow,
        None,
        "system",
        None,
        None,
    )
    .unwrap();
    store.create_role_binding(&binding).await.unwrap();
    assert_eq!(store.list_active_super_admin_ids().await.unwrap(), vec![admin.id]);

    // Real FOR UPDATE SKIP LOCKED Outbox test
    let msg = OutboxMessage::new(
        "project.created",
        format!("project:{}", proj.id),
        serde_json::json!({ "project_id": proj.id }),
    );
    store.enqueue_outbox(&msg).await.unwrap();
    let claimed = store.claim_next_outbox(Utc::now()).await.unwrap().unwrap();
    assert_eq!(claimed.id, msg.id);
    assert_eq!(claimed.attempts, 1);
    store.mark_outbox_done(claimed.id, Utc::now()).await.unwrap();
    assert!(store.claim_next_outbox(Utc::now()).await.unwrap().is_none());

    // Partitioned audit_events insert + query
    let audit = AuditRecord {
        id: Uuid::new_v4(),
        occurred_at: Utc::now(),
        source_service: "control-plane".into(),
        tenant_id: Some(tenant.id),
        project_id: Some(proj.id),
        actor_id: admin.id.to_string(),
        actor_kind: ActorKind::Human,
        request_id: "pg-it-1".into(),
        source_ip: Some("127.0.0.1".into()),
        action: "pg.integration.verified".into(),
        resource_type: "project".into(),
        resource_id: proj.id.to_string(),
        outcome: AuditOutcome::Success,
        before_state: None,
        after_state: Some(serde_json::json!({ "status": "ok" })),
        details: serde_json::json!({ "pg_version": 16 }),
    };
    store.append_audit(&audit).await.unwrap();
    let found = store
        .query_audit(&AuditQuery {
            action: Some("pg.integration.verified".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, audit.id);
}
