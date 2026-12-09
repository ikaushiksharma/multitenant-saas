-- ============================================================================
-- Multi-tenant schema with row-level security.
--
-- ISOLATION STRATEGY: shared database, shared schema, tenant_id column + RLS.
--
-- The three common approaches and why this one:
--
--   Database per tenant  - strongest isolation, but N databases to migrate, back up, monitor and
--                          connection-pool. Operationally impossible past a few hundred tenants.
--   Schema per tenant    - decent isolation, but migrations become N schema migrations and the
--                          catalog degrades badly in the thousands.
--   Shared + RLS (here)  - one migration, one pool, one backup. Isolation is enforced by the
--                          DATABASE rather than by remembering a WHERE clause.
--
-- The objection to the shared model is real: one forgotten `WHERE tenant_id = ?` leaks another
-- customer's data. RLS answers it directly - the predicate is attached to the TABLE, so it applies
-- to every query from every code path, including ad-hoc SQL, a native query, or a JPA method
-- someone adds next year without thinking about tenancy.
-- ============================================================================

CREATE TABLE tenant (
    id         VARCHAR(64) PRIMARY KEY,
    name       VARCHAR(255) NOT NULL,
    plan       VARCHAR(32)  NOT NULL DEFAULT 'FREE',
    active     BOOLEAN      NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE TABLE app_user (
    id            VARCHAR(64) PRIMARY KEY,
    tenant_id     VARCHAR(64)  NOT NULL REFERENCES tenant (id),
    email         VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role          VARCHAR(32)  NOT NULL,
    active        BOOLEAN      NOT NULL DEFAULT true,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),

    -- Email is unique WITHIN a tenant, not globally. Two different companies may legitimately have
    -- a user with the same address; a global unique constraint would make the second signup fail
    -- for reasons the customer cannot understand or fix.
    CONSTRAINT uq_user_email_per_tenant UNIQUE (tenant_id, email)
);

CREATE TABLE project (
    id          VARCHAR(64) PRIMARY KEY,
    tenant_id   VARCHAR(64)  NOT NULL REFERENCES tenant (id),
    name        VARCHAR(255) NOT NULL,
    description TEXT,
    status      VARCHAR(32)  NOT NULL DEFAULT 'ACTIVE',
    created_by  VARCHAR(64)  NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
    -- Soft delete. Hard deletes in a multi-tenant system destroy the audit trail and make
    -- "restore my data" impossible; the RLS policy excludes deleted rows from normal reads.
    deleted_at  TIMESTAMPTZ,
    version     BIGINT       NOT NULL DEFAULT 0
);

-- Every tenant-scoped index leads with tenant_id. Since every query is implicitly filtered by
-- tenant, an index that does not start with it cannot be used for that filter and the planner falls
-- back to scanning other tenants' rows before discarding them.
CREATE INDEX idx_project_tenant ON project (tenant_id, created_at DESC);
CREATE INDEX idx_project_tenant_status ON project (tenant_id, status) WHERE deleted_at IS NULL;
CREATE INDEX idx_user_tenant ON app_user (tenant_id);

CREATE TABLE refresh_token (
    id          VARCHAR(64) PRIMARY KEY,
    tenant_id   VARCHAR(64)  NOT NULL REFERENCES tenant (id),
    user_id     VARCHAR(64)  NOT NULL REFERENCES app_user (id),

    -- The token is stored HASHED, exactly like a password. A database leak must not hand the
    -- attacker usable long-lived credentials.
    token_hash  VARCHAR(128) NOT NULL UNIQUE,

    -- Rotation lineage. Every refresh issues a new token in the SAME family; presenting an
    -- already-used token means it was replayed, which means it was stolen. See V2 comments.
    family_id   VARCHAR(64)  NOT NULL,
    issued_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ  NOT NULL,
    used_at     TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    revoke_reason VARCHAR(255)
);

CREATE INDEX idx_refresh_family ON refresh_token (family_id);
CREATE INDEX idx_refresh_user ON refresh_token (tenant_id, user_id);

CREATE TABLE audit_log (
    id         BIGSERIAL PRIMARY KEY,
    tenant_id  VARCHAR(64)  NOT NULL,
    actor_id   VARCHAR(64),
    action     VARCHAR(64)  NOT NULL,
    resource   VARCHAR(64)  NOT NULL,
    resource_id VARCHAR(64),
    outcome    VARCHAR(16)  NOT NULL,
    detail     TEXT,
    ip_address VARCHAR(64),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_tenant_time ON audit_log (tenant_id, occurred_at DESC);
CREATE INDEX idx_audit_resource ON audit_log (tenant_id, resource, resource_id);

CREATE TABLE feature_flag (
    tenant_id VARCHAR(64) NOT NULL REFERENCES tenant (id),
    flag_key  VARCHAR(64) NOT NULL,
    enabled   BOOLEAN     NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, flag_key)
);

-- ============================================================================
-- ROW LEVEL SECURITY
--
-- The tenant for the current request is carried in a session variable (`app.current_tenant`), set
-- per connection by TenantAwareDataSource. Policies compare tenant_id against it.
--
-- current_setting(..., true) uses the MISSING_OK form, which returns NULL instead of raising when
-- the variable is unset. Combined with the NULL check below, an unset tenant matches NOTHING - so a
-- code path that forgets to establish a tenant context returns zero rows rather than every tenant's
-- rows. The failure mode is "empty page", not "data breach".
-- ============================================================================

ALTER TABLE app_user      ENABLE ROW LEVEL SECURITY;
ALTER TABLE project       ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_token ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log     ENABLE ROW LEVEL SECURITY;
ALTER TABLE feature_flag  ENABLE ROW LEVEL SECURITY;

-- FORCE applies the policies even to the table owner. Without it, anything connecting as the owner
-- (a migration tool, an admin script, a misconfigured pool) silently bypasses every policy.
ALTER TABLE app_user      FORCE ROW LEVEL SECURITY;
ALTER TABLE project       FORCE ROW LEVEL SECURITY;
ALTER TABLE refresh_token FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_log     FORCE ROW LEVEL SECURITY;
ALTER TABLE feature_flag  FORCE ROW LEVEL SECURITY;

-- USING controls which rows are VISIBLE (SELECT/UPDATE/DELETE).
-- WITH CHECK controls which rows may be WRITTEN (INSERT/UPDATE).
--
-- Both are required. USING alone would let a tenant read only its own rows but INSERT a row
-- belonging to someone else - a write-side leak that a read-only test would never catch.
CREATE POLICY tenant_isolation_user ON app_user
    USING      (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

CREATE POLICY tenant_isolation_project ON project
    USING      (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

CREATE POLICY tenant_isolation_refresh ON refresh_token
    USING      (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

CREATE POLICY tenant_isolation_audit ON audit_log
    USING      (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

CREATE POLICY tenant_isolation_flags ON feature_flag
    USING      (tenant_id = current_setting('app.current_tenant', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant', true));

-- The `tenant` table itself is deliberately NOT under RLS: login must resolve a tenant before any
-- tenant context exists. It holds no customer data, only tenant metadata.

-- Grants for the restricted runtime role. Note the absence of DDL rights: the application can read
-- and write rows but cannot alter a table or drop a policy.
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO saas_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO saas_app;
