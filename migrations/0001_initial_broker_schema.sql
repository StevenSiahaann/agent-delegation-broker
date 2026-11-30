-- ==============================================================================
-- MIGRATION 0001: Enterprise SSO & Agent Delegation Broker (PostgreSQL 18)
-- ==============================================================================
-- Compliance:
--   - Rule 04: 3NF Command Model, UUIDv7 PKs (PostgreSQL 18 native uuidv7()),
--              version column, FK B-Tree indexes, idempotency & outbox tables
--   - Rule 14: Append-only audit_logs (zero UPDATE/DELETE for runtime app role)
--   - Rule 16: Transactional inbox_events & dead_letter_events
--   - Rule 18: FORCE ROW LEVEL SECURITY + NOBYPASSRLS role separation
-- ==============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ------------------------------------------------------------------------------
-- 1. LEAST-PRIVILEGE DATABASE ROLES (Defense-in-Depth)
-- ------------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'broker_app') THEN
    CREATE ROLE broker_app LOGIN PASSWORD 'broker_app_local_dev_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'broker_worker') THEN
    CREATE ROLE broker_worker LOGIN PASSWORD 'broker_worker_local_dev_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END
$$;

-- ------------------------------------------------------------------------------
-- 2. CORE DOMAIN TABLES (3NF Command Model)
-- ------------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS tenants (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  slug VARCHAR(64) NOT NULL UNIQUE,
  display_name VARCHAR(160) NOT NULL,
  revocation_epoch INT NOT NULL DEFAULT 1,
  scope_policy JSONB NOT NULL DEFAULT '{"allowed_scopes":[],"high_risk_scopes":[]}'::jsonb,
  status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DELETED')),
  version INT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_by UUID NULL,
  deleted_at TIMESTAMPTZ NULL
);

CREATE TABLE IF NOT EXISTS idp_connections (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  protocol VARCHAR(16) NOT NULL CHECK (protocol IN ('OIDC', 'SAML2')),
  display_name VARCHAR(160) NOT NULL,
  issuer_url TEXT NOT NULL,
  encrypted_config TEXT NOT NULL, -- AES-256-GCM envelope (AAD = tenant_id:idp_config)
  status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
  version INT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_by UUID NULL,
  deleted_at TIMESTAMPTZ NULL,
  UNIQUE (tenant_id, issuer_url, protocol)
);
CREATE INDEX IF NOT EXISTS idx_idp_connections_tenant ON idp_connections(tenant_id, status);

CREATE TABLE IF NOT EXISTS user_sessions (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  idp_connection_id UUID NOT NULL REFERENCES idp_connections(id) ON DELETE RESTRICT,
  external_sub VARCHAR(255) NOT NULL,
  idp_session_index VARCHAR(255) NULL,
  granted_scopes TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED', 'EXPIRED')),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ NULL,
  revocation_reason VARCHAR(64) NULL,
  version INT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_by UUID NULL
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_tenant_sub ON user_sessions(tenant_id, external_sub, status);
CREATE INDEX IF NOT EXISTS idx_user_sessions_idp ON user_sessions(idp_connection_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_idp_sid ON user_sessions(tenant_id, idp_session_index) WHERE idp_session_index IS NOT NULL;

CREATE TABLE IF NOT EXISTS agents (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  client_id VARCHAR(128) NOT NULL,
  display_name VARCHAR(160) NOT NULL,
  public_jwk JSONB NOT NULL,
  max_allowed_scopes TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  allowed_audiences TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  require_dpop BOOLEAN NOT NULL DEFAULT FALSE,
  status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
  version INT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_by UUID NULL,
  deleted_at TIMESTAMPTZ NULL,
  UNIQUE (tenant_id, client_id)
);
CREATE INDEX IF NOT EXISTS idx_agents_tenant_status ON agents(tenant_id, status);

CREATE TABLE IF NOT EXISTS resource_servers (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  client_id VARCHAR(128) NOT NULL,
  audience_uri VARCHAR(255) NOT NULL,
  display_name VARCHAR(160) NOT NULL,
  public_jwk JSONB NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
  version INT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_by UUID NULL,
  UNIQUE (tenant_id, client_id),
  UNIQUE (tenant_id, audience_uri)
);
CREATE INDEX IF NOT EXISTS idx_resource_servers_tenant ON resource_servers(tenant_id, status);

CREATE TABLE IF NOT EXISTS delegation_grants (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  user_session_id UUID NOT NULL REFERENCES user_sessions(id) ON DELETE RESTRICT,
  agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
  parent_grant_id UUID NULL REFERENCES delegation_grants(id) ON DELETE RESTRICT,
  chain_depth INT NOT NULL DEFAULT 1 CHECK (chain_depth BETWEEN 1 AND 2),
  allow_sub_delegation BOOLEAN NOT NULL DEFAULT FALSE,
  delegated_scopes TEXT[] NOT NULL,
  target_audience VARCHAR(255) NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'REVOKED', 'AUTO_SUSPENDED', 'EXPIRED')),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ NULL,
  revocation_reason VARCHAR(64) NULL,
  version INT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_by UUID NULL
);
CREATE INDEX IF NOT EXISTS idx_delegation_grants_tenant_status ON delegation_grants(tenant_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_delegation_grants_session ON delegation_grants(user_session_id);
CREATE INDEX IF NOT EXISTS idx_delegation_grants_agent ON delegation_grants(agent_id);
CREATE INDEX IF NOT EXISTS idx_delegation_grants_parent ON delegation_grants(parent_grant_id) WHERE parent_grant_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS issued_tokens (
  jti UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  delegation_grant_id UUID NOT NULL REFERENCES delegation_grants(id) ON DELETE RESTRICT,
  subject_sub VARCHAR(255) NOT NULL,
  actor_chain JSONB NOT NULL,
  target_audience VARCHAR(255) NOT NULL,
  scopes TEXT[] NOT NULL,
  dpop_jkt VARCHAR(128) NULL,
  kid VARCHAR(64) NOT NULL,
  tenant_epoch INT NOT NULL,
  issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ NULL,
  CONSTRAINT chk_issued_token_max_ttl CHECK (expires_at <= issued_at + INTERVAL '300 seconds')
);
CREATE INDEX IF NOT EXISTS idx_issued_tokens_tenant_grant ON issued_tokens(tenant_id, delegation_grant_id);
CREATE INDEX IF NOT EXISTS idx_issued_tokens_tenant_exp ON issued_tokens(tenant_id, expires_at);

CREATE TABLE IF NOT EXISTS hitl_approvals (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  delegation_grant_id UUID NOT NULL REFERENCES delegation_grants(id) ON DELETE RESTRICT,
  requested_by_agent_id UUID NOT NULL REFERENCES agents(id) ON DELETE RESTRICT,
  high_risk_scopes TEXT[] NOT NULL,
  justification TEXT NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'CONSUMED', 'EXPIRED')),
  approved_by_sub VARCHAR(255) NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ NULL,
  version INT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_hitl_approvals_tenant_grant ON hitl_approvals(tenant_id, delegation_grant_id, status);
CREATE INDEX IF NOT EXISTS idx_hitl_approvals_agent ON hitl_approvals(requested_by_agent_id);

CREATE TABLE IF NOT EXISTS signing_keys (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  kid VARCHAR(64) NOT NULL UNIQUE,
  algorithm VARCHAR(16) NOT NULL DEFAULT 'EdDSA' CHECK (algorithm IN ('EdDSA', 'ES256')),
  public_jwk JSONB NOT NULL,
  encrypted_private_jwk TEXT NOT NULL, -- AES-256-GCM envelope (AAD = tenant_id:signing_key)
  status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'VERIFY_ONLY', 'RETIRED')),
  activated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  rotates_at TIMESTAMPTZ NULL,
  retired_at TIMESTAMPTZ NULL,
  version INT NOT NULL DEFAULT 1,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_signing_keys_tenant_status ON signing_keys(tenant_id, status);

-- ------------------------------------------------------------------------------
-- 3. INFRASTRUCTURE & COMPLIANCE TABLES (Aligned with schema-baseline.sql)
-- ------------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS idempotency_keys (
  key VARCHAR(255) NOT NULL,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  request_hash CHAR(64) NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'PROCESSING' CHECK (status IN ('PROCESSING', 'COMPLETED', 'FAILED')),
  response_code INT NULL,
  response_body JSONB NULL,
  locked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, key)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires_at ON idempotency_keys(expires_at);

CREATE TABLE IF NOT EXISTS outbox_events (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  aggregate_type VARCHAR(128) NOT NULL,
  aggregate_id UUID NOT NULL,
  event_type VARCHAR(128) NOT NULL,
  payload JSONB NOT NULL,
  traceparent VARCHAR(128) NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'PROCESSING', 'PUBLISHED', 'FAILED')),
  retry_count INT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  processed_at TIMESTAMPTZ NULL
);
CREATE INDEX IF NOT EXISTS idx_outbox_poll ON outbox_events(status, created_at) WHERE status IN ('PENDING', 'FAILED');
CREATE INDEX IF NOT EXISTS idx_outbox_tenant_aggregate ON outbox_events(tenant_id, aggregate_type, aggregate_id);

CREATE TABLE IF NOT EXISTS inbox_events (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  event_id VARCHAR(128) NOT NULL,
  producer VARCHAR(128) NOT NULL,
  event_type VARCHAR(128) NOT NULL,
  payload JSONB NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'PROCESSED' CHECK (status IN ('PROCESSING', 'PROCESSED', 'FAILED')),
  processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT uq_inbox_producer_event UNIQUE (tenant_id, producer, event_id)
);
CREATE INDEX IF NOT EXISTS idx_inbox_tenant_status ON inbox_events(tenant_id, status);

CREATE TABLE IF NOT EXISTS dead_letter_events (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  original_event_id VARCHAR(128) NOT NULL,
  event_type VARCHAR(128) NOT NULL,
  payload JSONB NOT NULL,
  error_message TEXT NOT NULL,
  error_stack TEXT NULL,
  retry_count INT NOT NULL DEFAULT 0,
  status VARCHAR(32) NOT NULL DEFAULT 'QUARANTINED' CHECK (status IN ('QUARANTINED', 'REPLAYED', 'DISCARDED')),
  original_trace_id VARCHAR(64) NULL,
  quarantined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  replayed_at TIMESTAMPTZ NULL
);
CREATE INDEX IF NOT EXISTS idx_dlq_tenant_status ON dead_letter_events(tenant_id, status);

CREATE TABLE IF NOT EXISTS audit_logs (
  id UUID PRIMARY KEY DEFAULT uuidv7(),
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  actor_id VARCHAR(128) NOT NULL,
  actor_role VARCHAR(64) NOT NULL,
  action VARCHAR(128) NOT NULL,
  resource_type VARCHAR(64) NOT NULL,
  resource_id VARCHAR(128) NOT NULL,
  diff JSONB NULL,
  ip_address VARCHAR(45) NULL,
  user_agent TEXT NULL,
  trace_id VARCHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_resource ON audit_logs(tenant_id, resource_type, resource_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_logs(tenant_id, actor_id, created_at DESC);

-- CQRS Denormalized Read Projection for Active Delegations Dashboard
CREATE TABLE IF NOT EXISTS delegation_activity_views (
  grant_id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE RESTRICT,
  subject_sub VARCHAR(255) NOT NULL,
  agent_client_id VARCHAR(128) NOT NULL,
  agent_display_name VARCHAR(160) NOT NULL,
  target_audience VARCHAR(255) NOT NULL,
  delegated_scopes TEXT[] NOT NULL,
  status VARCHAR(24) NOT NULL,
  tokens_issued_count INT NOT NULL DEFAULT 0,
  last_token_issued_at TIMESTAMPTZ NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_delegation_views_tenant ON delegation_activity_views(tenant_id, status, updated_at DESC);

-- ------------------------------------------------------------------------------
-- 4. FORCE ROW LEVEL SECURITY (Rule 18 — Hard Database-Engine Isolation)
-- ------------------------------------------------------------------------------
DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'idp_connections',
    'user_sessions',
    'agents',
    'resource_servers',
    'delegation_grants',
    'issued_tokens',
    'hitl_approvals',
    'signing_keys',
    'idempotency_keys',
    'outbox_events',
    'inbox_events',
    'dead_letter_events',
    'audit_logs',
    'delegation_activity_views'
  ]
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_%I ON %I', tbl, tbl);
    EXECUTE format(
      'CREATE POLICY tenant_isolation_%I ON %I FOR ALL USING (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::UUID) WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant_id'', true), '''')::UUID)',
      tbl, tbl
    );
  END LOOP;
END
$$;

-- Tenants table itself is also RLS-protected by id
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_tenants ON tenants;
CREATE POLICY tenant_isolation_tenants ON tenants
  FOR ALL
  USING (id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID)
  WITH CHECK (id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);

-- Worker read/claim policy for cross-tenant Outbox & DLQ background processing
DROP POLICY IF EXISTS worker_outbox_access ON outbox_events;
CREATE POLICY worker_outbox_access ON outbox_events
  FOR ALL TO broker_worker
  USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS worker_dlq_access ON dead_letter_events;
CREATE POLICY worker_dlq_access ON dead_letter_events
  FOR ALL TO broker_worker
  USING (true) WITH CHECK (true);

-- ------------------------------------------------------------------------------
-- 5. MINIMAL SECURITY DEFINER TENANT RESOLVER (Pre-RLS Ingress Boundary)
-- ------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION resolve_tenant_by_slug(p_slug TEXT)
RETURNS TABLE(id UUID, slug VARCHAR(64), status VARCHAR(24), revocation_epoch INT)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT t.id, t.slug, t.status, t.revocation_epoch
  FROM tenants t
  WHERE t.slug = p_slug AND t.deleted_at IS NULL
  LIMIT 1;
$$;

-- ------------------------------------------------------------------------------
-- 6. LEAST-PRIVILEGE GRANTS (Append-Only audit_logs Enforcement)
-- ------------------------------------------------------------------------------
GRANT USAGE ON SCHEMA public TO broker_app, broker_worker;

GRANT SELECT, INSERT, UPDATE, DELETE ON
  tenants,
  idp_connections,
  user_sessions,
  agents,
  resource_servers,
  delegation_grants,
  issued_tokens,
  hitl_approvals,
  signing_keys,
  idempotency_keys,
  outbox_events,
  inbox_events,
  dead_letter_events,
  delegation_activity_views
TO broker_app;

-- APPEND-ONLY ENFORCEMENT: broker_app can NEVER UPDATE or DELETE audit_logs!
REVOKE ALL ON audit_logs FROM broker_app;
GRANT SELECT, INSERT ON audit_logs TO broker_app;

GRANT EXECUTE ON FUNCTION resolve_tenant_by_slug(TEXT) TO broker_app;

GRANT SELECT, INSERT, UPDATE ON outbox_events, dead_letter_events TO broker_worker;

