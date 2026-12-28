/**
 * PostgreSQL 16 + RLS production schema & async connector for MeowHub.
 *
 * Uses optional peer `pg` with `SET LOCAL app.current_org_id` Row-Level Security across
 * all multi-tenant tables.
 */

export const POSTGRES_HUB_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS meow_schema_versions (
    component TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hub_sessions (
    session_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_hub_sessions_org ON hub_sessions(org_id);

CREATE TABLE IF NOT EXISTS hub_event_frames (
    session_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    frame_json JSONB NOT NULL,
    PRIMARY KEY (session_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_hub_frames_org ON hub_event_frames(session_id, org_id, seq);

CREATE TABLE IF NOT EXISTS hub_principals (
    principal_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    payload_json JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_hitl_tickets (
    ticket_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    payload_json JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hub_tickets_org ON hub_hitl_tickets(org_id);

CREATE TABLE IF NOT EXISTS hub_idempotency_keys (
    idempotency_key TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hub_budget_policies (
    org_id TEXT NOT NULL,
    team_id TEXT NOT NULL,
    cap_num TEXT NOT NULL,
    cap_den TEXT NOT NULL,
    warn_num TEXT NOT NULL,
    warn_den TEXT NOT NULL,
    downgrade_model_id TEXT NOT NULL,
    PRIMARY KEY (org_id, team_id)
);

CREATE TABLE IF NOT EXISTS hub_finops_entries (
    entry_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    team_id TEXT NOT NULL,
    harness_id TEXT NOT NULL,
    category TEXT NOT NULL,
    cost_num TEXT NOT NULL,
    cost_den TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_hub_finops_org ON hub_finops_entries(org_id);

CREATE TABLE IF NOT EXISTS hub_audit_records (
    record_id TEXT PRIMARY KEY,
    track TEXT NOT NULL,
    org_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    payload_json JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hub_audit_org ON hub_audit_records(org_id, track, seq);

CREATE TABLE IF NOT EXISTS hub_a2a_tasks (
    task_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    context_id TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_hub_a2a_org_ctx ON hub_a2a_tasks(org_id, context_id);

CREATE TABLE IF NOT EXISTS hub_async_jobs (
    run_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    status TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_hub_async_org ON hub_async_jobs(org_id);

CREATE TABLE IF NOT EXISTS hub_webhook_dedup (
    dedup_key TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Row-Level Security (RLS) Fail-Closed tenant isolation policies (all 11 multi-tenant tables + FORCE)
ALTER TABLE hub_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_sessions FORCE ROW LEVEL SECURITY;
ALTER TABLE hub_event_frames ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_event_frames FORCE ROW LEVEL SECURITY;
ALTER TABLE hub_principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_principals FORCE ROW LEVEL SECURITY;
ALTER TABLE hub_hitl_tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_hitl_tickets FORCE ROW LEVEL SECURITY;
ALTER TABLE hub_idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_idempotency_keys FORCE ROW LEVEL SECURITY;
ALTER TABLE hub_budget_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_budget_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE hub_finops_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_finops_entries FORCE ROW LEVEL SECURITY;
ALTER TABLE hub_audit_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_audit_records FORCE ROW LEVEL SECURITY;
ALTER TABLE hub_a2a_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_a2a_tasks FORCE ROW LEVEL SECURITY;
ALTER TABLE hub_async_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_async_jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE hub_webhook_dedup ENABLE ROW LEVEL SECURITY;
ALTER TABLE hub_webhook_dedup FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'hub_sessions',
        'hub_event_frames',
        'hub_principals',
        'hub_hitl_tickets',
        'hub_idempotency_keys',
        'hub_budget_policies',
        'hub_finops_entries',
        'hub_audit_records',
        'hub_a2a_tasks',
        'hub_async_jobs',
        'hub_webhook_dedup'
    ] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', tbl || '_org_rls', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON %I USING ('
            'current_setting(''app.bypass_rls'', true) = ''on'' '
            'OR org_id = NULLIF(current_setting(''app.current_org_id'', true), '''')'
            ') WITH CHECK ('
            'current_setting(''app.bypass_rls'', true) = ''on'' '
            'OR org_id = NULLIF(current_setting(''app.current_org_id'', true), '''')'
            ')',
            tbl || '_org_rls',
            tbl
        );
    END LOOP;
END $$;

INSERT INTO meow_schema_versions (component, version, description)
VALUES ('meowhub_state', 2, 'MeowHub PG16 + Fail-Closed FORCE RLS across all 11 multi-tenant tables')
ON CONFLICT (component) DO NOTHING;
`;

interface PgQueryResult {
  rows: Array<Record<string, unknown>>;
  rowCount?: number | null;
}

interface PgClientLike {
  query(sql: string, params?: unknown[]): Promise<PgQueryResult>;
  release(err?: Error | boolean): void;
}

interface PgPoolLike {
  connect(): Promise<PgClientLike>;
  end(): Promise<void>;
  on?(event: "error", listener: (err: Error) => void): void;
}

/**
 * Production PostgreSQL 16 + RLS store adapter (optional peer `pg`).
 */
export class PostgresHubStore {
  public readonly backendName = "postgres_rls";
  private readonly _dsn: string;
  private _pool: PgPoolLike | null = null;
  private _poolPromise: Promise<PgPoolLike> | null = null;
  private _closed = false;

  public constructor(dsn: string) {
    if (!dsn || !dsn.trim()) {
      throw new Error("POSTGRES_DSN_REQUIRED");
    }
    this._dsn = dsn.trim();
  }

  private async getPool(): Promise<PgPoolLike> {
    if (this._closed) {
      throw new Error("POSTGRES_STORE_CLOSED");
    }
    if (this._pool) return this._pool;
    if (this._poolPromise) return this._poolPromise;

    this._poolPromise = (async () => {
      let created: PgPoolLike | null = null;
      try {
        const modName = "pg";
        const pgMod = (await import(modName)) as {
          Pool?: new (opts: Record<string, unknown>) => PgPoolLike;
          default?: { Pool?: new (opts: Record<string, unknown>) => PgPoolLike };
        };
        const PoolCtor = pgMod.Pool ?? pgMod.default?.Pool;
        if (!PoolCtor) {
          throw new Error("pg Pool constructor unavailable; install optional peer `pg`");
        }
        created = new PoolCtor({
          connectionString: this._dsn,
          max: 16,
          connectionTimeoutMillis: 10_000,
          idleTimeoutMillis: 30_000,
        });
        created.on?.("error", () => {
          // prevent unhandled EventEmitter 'error' crash on idle client drop
        });
        if (this._closed) {
          await created.end().catch(() => undefined);
          throw new Error("POSTGRES_STORE_CLOSED");
        }
        this._pool = created;
        return created;
      } catch (err) {
        if (created && this._pool !== created) {
          await created.end().catch(() => undefined);
        }
        throw err;
      } finally {
        this._poolPromise = null;
      }
    })();

    return this._poolPromise;
  }

  public async ensureSchema(): Promise<void> {
    const pool = await this.getPool();
    const client = await pool.connect();
    try {
      await client.query(POSTGRES_HUB_SCHEMA_SQL);
    } finally {
      client.release();
    }
  }

  public async withOrgTransaction<T>(
    orgId: string | null,
    fn: (client: PgClientLike) => Promise<T>,
  ): Promise<T> {
    const pool = await this.getPool();
    const client = await pool.connect();
    let releaseErr: Error | undefined;
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.bypass_rls', 'off', true)");
      await client.query("SELECT set_config('app.current_org_id', $1, true)", [orgId ?? ""]);
      const out = await fn(client);
      await client.query("COMMIT");
      return out;
    } catch (err) {
      try {
        await client.query("ROLLBACK");
      } catch (rbErr) {
        releaseErr = rbErr instanceof Error ? rbErr : new Error(String(rbErr));
      }
      throw err;
    } finally {
      client.release(releaseErr);
    }
  }

  public async close(): Promise<void> {
    if (this._closed) return;
    this._closed = true;
    const pending = this._poolPromise;
    this._poolPromise = null;
    let pool = this._pool;
    this._pool = null;
    if (!pool && pending) {
      pool = await pending.catch(() => null);
    }
    if (pool) {
      await pool.end();
    }
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}
