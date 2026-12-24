-- ============================================================================
-- User Control Plane Baseline Schema (PostgreSQL 16+)
-- 15 Core Tables across 6 Bounded Contexts:
--   BC-1 identity (6):        principals, local_credentials, idp_providers,
--                             idp_links, auth_sessions, access_tokens
--   BC-2 organization (2):    tenants, projects
--   BC-3 authorization (3):   policy_profiles, roles, role_bindings
--   BC-4 token_issuance (1):  signing_keys
--   BC-5 governance_sync (2): bifrost_bindings, outbox_events
--   BC-6 audit (1):           audit_events (monthly RANGE partitioned)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- BC-1: identity (6 tables)
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS principals (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind              TEXT NOT NULL CHECK (kind IN ('human', 'service_account')),
    username          TEXT NOT NULL UNIQUE,
    email             TEXT UNIQUE,
    display_name      TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active', 'disabled', 'locked', 'deleted')),
    primary_tenant_id UUID,
    authz_epoch       BIGINT NOT NULL DEFAULT 1,
    metadata          JSONB NOT NULL DEFAULT '{}'::jsonb,
    last_login_at     TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_principals_status
    ON principals(status) WHERE status != 'deleted';

CREATE TABLE IF NOT EXISTS local_credentials (
    principal_id         UUID PRIMARY KEY REFERENCES principals(id) ON DELETE CASCADE,
    password_hash        TEXT NOT NULL,
    password_updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    must_change_password BOOLEAN NOT NULL DEFAULT false,
    mfa_enabled          BOOLEAN NOT NULL DEFAULT false,
    mfa_totp_secret_enc  BYTEA,
    mfa_recovery_hashes  JSONB NOT NULL DEFAULT '[]'::jsonb,
    failed_attempts      INT NOT NULL DEFAULT 0,
    locked_until         TIMESTAMPTZ,
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS idp_providers (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug                TEXT NOT NULL UNIQUE,
    display_name        TEXT NOT NULL,
    protocol            TEXT NOT NULL CHECK (protocol IN ('oidc', 'oauth2', 'ldap')),
    enabled             BOOLEAN NOT NULL DEFAULT true,
    config_json         JSONB NOT NULL,
    secrets_enc         BYTEA,
    jit_provisioning    BOOLEAN NOT NULL DEFAULT true,
    default_tenant_id   UUID,
    group_role_mappings JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS idp_links (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    idp_provider_id UUID NOT NULL REFERENCES idp_providers(id) ON DELETE CASCADE,
    external_sub    TEXT NOT NULL,
    principal_id    UUID NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    external_email  TEXT,
    external_groups TEXT[] NOT NULL DEFAULT '{}',
    last_synced_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (idp_provider_id, external_sub)
);
CREATE INDEX IF NOT EXISTS idx_idp_links_principal ON idp_links(principal_id);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    principal_id       UUID NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    token_family_id    UUID NOT NULL,
    refresh_token_hash CHAR(64) NOT NULL UNIQUE,
    auth_method        TEXT NOT NULL,
    ip_address         TEXT,
    user_agent         TEXT,
    expires_at         TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ,
    revoke_reason      TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_principal_active
    ON auth_sessions(principal_id, expires_at) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_auth_sessions_family
    ON auth_sessions(token_family_id);

CREATE TABLE IF NOT EXISTS access_tokens (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    principal_id     UUID NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    token_prefix     TEXT NOT NULL,
    token_hash       CHAR(64) NOT NULL UNIQUE,
    tenant_id        UUID,
    allowed_projects UUID[],
    scoped_perms     TEXT[],
    expires_at       TIMESTAMPTZ,
    revoked_at       TIMESTAMPTZ,
    last_used_at     TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_access_tokens_principal
    ON access_tokens(principal_id) WHERE revoked_at IS NULL;

-- ----------------------------------------------------------------------------
-- BC-2: organization (2 tables)
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS tenants (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug              TEXT NOT NULL UNIQUE,
    name              TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active', 'suspended', 'archived')),
    default_policy_id UUID,
    quotas_json       JSONB NOT NULL DEFAULT '{"max_projects": 50, "max_sandboxes": 20, "monthly_budget_usd": 500}'::jsonb,
    created_by        UUID REFERENCES principals(id),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS projects (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    slug              TEXT NOT NULL,
    name              TEXT NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'active'
                      CHECK (status IN ('active', 'archived')),
    default_policy_id UUID,
    enabled_services  TEXT[] NOT NULL DEFAULT ARRAY['agent-platform', 'filebase', 'mem0', 'bifrost'],
    created_by        UUID REFERENCES principals(id),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, slug)
);
CREATE INDEX IF NOT EXISTS idx_projects_tenant_active
    ON projects(tenant_id) WHERE status = 'active';

-- ----------------------------------------------------------------------------
-- BC-3: authorization (3 tables)
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS policy_profiles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id   UUID REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    spec_json   JSONB NOT NULL,
    version     INT NOT NULL DEFAULT 1,
    created_by  UUID REFERENCES principals(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_policy_profiles_tenant ON policy_profiles(tenant_id);

CREATE TABLE IF NOT EXISTS roles (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         UUID REFERENCES tenants(id) ON DELETE CASCADE,
    slug              TEXT NOT NULL,
    name              TEXT NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    scope_level       TEXT NOT NULL CHECK (scope_level IN ('platform', 'tenant', 'project')),
    is_system         BOOLEAN NOT NULL DEFAULT false,
    permissions       TEXT[] NOT NULL DEFAULT '{}',
    default_policy_id UUID REFERENCES policy_profiles(id) ON DELETE SET NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_roles_tenant_slug
    ON roles ((COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)), slug);
CREATE INDEX IF NOT EXISTS idx_roles_perms_gin ON roles USING GIN (permissions);

CREATE TABLE IF NOT EXISTS role_bindings (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    principal_id       UUID NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    role_id            UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    scope_type         TEXT NOT NULL CHECK (scope_type IN ('platform', 'tenant', 'project')),
    tenant_id          UUID REFERENCES tenants(id) ON DELETE CASCADE,
    project_id         UUID REFERENCES projects(id) ON DELETE CASCADE,
    effect             TEXT NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow', 'deny')),
    policy_override_id UUID REFERENCES policy_profiles(id) ON DELETE SET NULL,
    source             TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'idp_sync', 'system')),
    expires_at         TIMESTAMPTZ,
    granted_by         UUID REFERENCES principals(id),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_scope_consistency CHECK (
        (scope_type = 'platform' AND tenant_id IS NULL AND project_id IS NULL) OR
        (scope_type = 'tenant'   AND tenant_id IS NOT NULL AND project_id IS NULL) OR
        (scope_type = 'project'  AND tenant_id IS NOT NULL AND project_id IS NOT NULL)
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_role_binding
    ON role_bindings (
        principal_id, role_id, scope_type,
        (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)),
        (COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid)),
        effect
    );
CREATE INDEX IF NOT EXISTS idx_role_bindings_principal ON role_bindings(principal_id);
CREATE INDEX IF NOT EXISTS idx_role_bindings_tenant_project ON role_bindings(tenant_id, project_id);

-- ----------------------------------------------------------------------------
-- BC-4: token_issuance (1 table)
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS signing_keys (
    kid             TEXT PRIMARY KEY,
    algorithm       TEXT NOT NULL DEFAULT 'EdDSA',
    public_jwk      JSONB NOT NULL,
    private_key_enc BYTEA NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('active', 'verify_only', 'retired')),
    activated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    retire_after    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_signing_keys_single_active
    ON signing_keys ((1)) WHERE status = 'active';

-- ----------------------------------------------------------------------------
-- BC-5: governance_sync (2 tables)
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS bifrost_bindings (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entity_kind          TEXT NOT NULL CHECK (entity_kind IN ('customer', 'team', 'vk_user_cli', 'vk_user_project', 'vk_user_mcp', 'vk_service')),
    tenant_id            UUID REFERENCES tenants(id) ON DELETE CASCADE,
    project_id           UUID REFERENCES projects(id) ON DELETE CASCADE,
    principal_id         UUID REFERENCES principals(id) ON DELETE CASCADE,
    bifrost_object_id    TEXT NOT NULL,
    bifrost_vk_value_enc BYTEA,
    bifrost_vk_prefix    TEXT,
    is_active            BOOLEAN NOT NULL DEFAULT true,
    desired_policy_hash  CHAR(64) NOT NULL,
    applied_policy_hash  CHAR(64),
    sync_status          TEXT NOT NULL DEFAULT 'pending'
                         CHECK (sync_status IN ('pending', 'synced', 'drift', 'failed', 'revoked')),
    last_error           TEXT,
    last_synced_at       TIMESTAMPTZ,
    rotated_at           TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_bifrost_binding_target
    ON bifrost_bindings (
        entity_kind,
        (COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)),
        (COALESCE(project_id, '00000000-0000-0000-0000-000000000000'::uuid)),
        (COALESCE(principal_id, '00000000-0000-0000-0000-000000000000'::uuid))
    );
CREATE INDEX IF NOT EXISTS idx_bifrost_bindings_sync ON bifrost_bindings(sync_status, updated_at);

CREATE TABLE IF NOT EXISTS outbox_events (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type    TEXT NOT NULL,
    aggregate_key TEXT NOT NULL,
    payload       JSONB NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending', 'processing', 'done', 'dead_letter')),
    attempts      INT NOT NULL DEFAULT 0,
    next_retry_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_outbox_pending
    ON outbox_events(status, next_retry_at) WHERE status IN ('pending', 'processing');
CREATE INDEX IF NOT EXISTS idx_outbox_agg
    ON outbox_events(aggregate_key, status);

-- ----------------------------------------------------------------------------
-- BC-6: audit (1 table, monthly RANGE partitioned, append-only)
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS audit_events (
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    occurred_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    source_service TEXT NOT NULL,
    tenant_id     UUID,
    project_id    UUID,
    actor_id      TEXT NOT NULL,
    actor_kind    TEXT NOT NULL CHECK (actor_kind IN ('human', 'service_account', 'agent_runtime', 'system')),
    request_id    TEXT NOT NULL,
    source_ip     TEXT,
    action        TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id   TEXT NOT NULL,
    outcome       TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
    before_state  JSONB,
    after_state   JSONB,
    details       JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (id, occurred_at)
) PARTITION BY RANGE (occurred_at);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_time ON audit_events(tenant_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor_time  ON audit_events(actor_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action_time ON audit_events(action, occurred_at DESC);

-- Helper to ensure monthly partition exists (idempotent)
CREATE OR REPLACE FUNCTION ensure_audit_partition(target_ts TIMESTAMPTZ) RETURNS VOID AS $$
DECLARE
    month_start TIMESTAMPTZ := date_trunc('month', target_ts AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';
    month_end   TIMESTAMPTZ := month_start + INTERVAL '1 month';
    part_name   TEXT := 'audit_events_' || to_char(month_start AT TIME ZONE 'UTC', 'YYYY_MM');
BEGIN
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF audit_events FOR VALUES FROM (%L) TO (%L)',
        part_name, month_start, month_end
    );
END;
$$ LANGUAGE plpgsql;

-- Pre-create default catch-all + current/next month partitions
CREATE TABLE IF NOT EXISTS audit_events_default PARTITION OF audit_events DEFAULT;
SELECT ensure_audit_partition(now());
SELECT ensure_audit_partition(now() + INTERVAL '1 month');
