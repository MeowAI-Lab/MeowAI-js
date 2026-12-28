-- PostgreSQL 16 Multi-Tenant Relational + Edge Ontology Schema
-- Enforces FORCE ROW LEVEL SECURITY + WITH CHECK + NULLIF(current_setting('app.current_tenant_id', true), '') on EVERY table.

CREATE TABLE IF NOT EXISTS ontology_object_types (
  tenant_id TEXT NOT NULL,
  type_name TEXT NOT NULL,
  payload JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, type_name)
);
ALTER TABLE ontology_object_types ENABLE ROW LEVEL SECURITY;
ALTER TABLE ontology_object_types FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ontology_object_types_tenant_rls ON ontology_object_types;
CREATE POLICY ontology_object_types_tenant_rls ON ontology_object_types
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

CREATE TABLE IF NOT EXISTS ontology_link_types (
  tenant_id TEXT NOT NULL,
  link_name TEXT NOT NULL,
  payload JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, link_name)
);
ALTER TABLE ontology_link_types ENABLE ROW LEVEL SECURITY;
ALTER TABLE ontology_link_types FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ontology_link_types_tenant_rls ON ontology_link_types;
CREATE POLICY ontology_link_types_tenant_rls ON ontology_link_types
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

CREATE TABLE IF NOT EXISTS ontology_objects (
  tenant_id TEXT NOT NULL,
  object_id TEXT NOT NULL,
  type_name TEXT NOT NULL,
  display_name TEXT NOT NULL,
  properties JSONB NOT NULL DEFAULT '{}'::JSONB,
  acl_roles TEXT[] NOT NULL DEFAULT ARRAY['admin']::TEXT[],
  version INTEGER NOT NULL DEFAULT 1,
  canonical_id TEXT,
  source_system TEXT,
  content_hash TEXT,
  fencing_token BIGINT NOT NULL DEFAULT 0,
  valid_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  invalid_at TIMESTAMPTZ,
  expired_at TIMESTAMPTZ,
  git_commit_sha TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
  PRIMARY KEY (tenant_id, object_id)
);
CREATE INDEX IF NOT EXISTS idx_ontology_objects_type ON ontology_objects (tenant_id, type_name);
CREATE INDEX IF NOT EXISTS idx_ontology_objects_temporal ON ontology_objects (tenant_id, valid_at, invalid_at);
ALTER TABLE ontology_objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE ontology_objects FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ontology_objects_tenant_rls ON ontology_objects;
CREATE POLICY ontology_objects_tenant_rls ON ontology_objects
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

CREATE TABLE IF NOT EXISTS ontology_links (
  tenant_id TEXT NOT NULL,
  link_id TEXT NOT NULL,
  link_name TEXT NOT NULL,
  source_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  properties JSONB NOT NULL DEFAULT '{}'::JSONB,
  acl_roles TEXT[] NOT NULL DEFAULT ARRAY['admin']::TEXT[],
  weight DOUBLE PRECISION NOT NULL DEFAULT 1.0,
  valid_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  invalid_at TIMESTAMPTZ,
  expired_at TIMESTAMPTZ,
  git_commit_sha TEXT,
  PRIMARY KEY (tenant_id, link_id)
);
CREATE INDEX IF NOT EXISTS idx_ontology_links_src ON ontology_links (tenant_id, source_id, link_name);
CREATE INDEX IF NOT EXISTS idx_ontology_links_dst ON ontology_links (tenant_id, target_id, link_name);
CREATE INDEX IF NOT EXISTS idx_ontology_links_temporal ON ontology_links (tenant_id, valid_at, invalid_at);
ALTER TABLE ontology_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE ontology_links FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ontology_links_tenant_rls ON ontology_links;
CREATE POLICY ontology_links_tenant_rls ON ontology_links
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

CREATE TABLE IF NOT EXISTS ontology_rules (
  tenant_id TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  target_type TEXT NOT NULL,
  payload JSONB NOT NULL,
  PRIMARY KEY (tenant_id, rule_id)
);
ALTER TABLE ontology_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE ontology_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ontology_rules_tenant_rls ON ontology_rules;
CREATE POLICY ontology_rules_tenant_rls ON ontology_rules
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

CREATE TABLE IF NOT EXISTS ontology_actions (
  tenant_id TEXT NOT NULL,
  action_name TEXT NOT NULL,
  target_type TEXT NOT NULL,
  payload JSONB NOT NULL,
  PRIMARY KEY (tenant_id, action_name)
);
ALTER TABLE ontology_actions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ontology_actions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ontology_actions_tenant_rls ON ontology_actions;
CREATE POLICY ontology_actions_tenant_rls ON ontology_actions
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

CREATE TABLE IF NOT EXISTS ontology_versions (
  tenant_id TEXT NOT NULL,
  ontology_version TEXT NOT NULL,
  ontology_sha256 TEXT NOT NULL,
  pack_payload JSONB NOT NULL,
  is_active BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, ontology_version)
);
ALTER TABLE ontology_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ontology_versions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ontology_versions_tenant_rls ON ontology_versions;
CREATE POLICY ontology_versions_tenant_rls ON ontology_versions
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

CREATE TABLE IF NOT EXISTS ontology_cdc_dlq (
  tenant_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  source_system TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  fencing_token BIGINT NOT NULL,
  error_message TEXT NOT NULL,
  raw_event JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, event_id)
);
ALTER TABLE ontology_cdc_dlq ENABLE ROW LEVEL SECURITY;
ALTER TABLE ontology_cdc_dlq FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ontology_cdc_dlq_tenant_rls ON ontology_cdc_dlq;
CREATE POLICY ontology_cdc_dlq_tenant_rls ON ontology_cdc_dlq
  USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
  WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));
