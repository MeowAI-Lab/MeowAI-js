/**
 * PostgreSQL 16 Ontology Store (`PostgresOntologyStore`) with Tenant RLS Context Binding.
 * Accepts an injected `PgPoolLike` (compatible with optional `pg` peer dependency)
 * so it is 100% offline-testable with zero mandatory runtime dependency on `pg`.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import type { OntologyContext } from "./domain/context.js";
import {
  ObjectInstanceSchema,
  ObjectLinkSchema,
  type ObjectInstance,
  type ObjectLink,
} from "./domain/models.js";

export interface PgQueryResult<Row = Record<string, unknown>> {
  rows: Row[];
  rowCount?: number | null;
}

export interface PgClientLike {
  query<Row = Record<string, unknown>>(
    text: string,
    values?: readonly unknown[],
  ): Promise<PgQueryResult<Row>>;
  release?: () => void;
}

export interface PgPoolLike {
  connect(): Promise<PgClientLike>;
  end?: () => Promise<void>;
}

export function loadPgSchemaSql(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    join(here, "pg_schema.sql"),
    join(here, "..", "src", "pg_schema.sql"),
  ];
  for (const p of candidates) {
    try {
      return readFileSync(p, "utf8");
    } catch {
      // try next
    }
  }
  throw new Error("Could not locate pg_schema.sql.");
}

export class PostgresOntologyStore {
  private readonly pool: PgPoolLike;

  public constructor(pool: PgPoolLike) {
    this.pool = pool;
  }

  public async withTenantTransaction<T>(
    tenantId: string,
    fn: (client: PgClientLike) => Promise<T>,
  ): Promise<T> {
    const tid = tenantId.trim();
    if (!tid) {
      throw new Error("PostgresOntologyStore requires a non-empty tenantId for RLS.");
    }
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('app.current_tenant_id', $1, true)", [tid]);
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (err) {
      try {
        await client.query("ROLLBACK");
      } catch {
        // ignore rollback error
      }
      throw err;
    } finally {
      client.release?.();
    }
  }

  public async initializeSchema(): Promise<void> {
    const sql = loadPgSchemaSql();
    const client = await this.pool.connect();
    try {
      await client.query(sql);
    } finally {
      client.release?.();
    }
  }

  public async upsertObject(ctx: OntologyContext, obj: ObjectInstance): Promise<ObjectInstance> {
    const parsed = ObjectInstanceSchema.parse(obj);
    if (parsed.tenant_id !== ctx.tenantId) {
      throw new Error("Tenant mismatch in PostgresOntologyStore.upsertObject.");
    }
    await this.withTenantTransaction(ctx.tenantId, async (client) => {
      await client.query(
        `INSERT INTO ontology_objects (
           tenant_id, object_id, type_name, display_name, properties, acl_roles,
           version, canonical_id, source_system, valid_at, invalid_at, expired_at,
           git_commit_sha, updated_at, metadata
         ) VALUES (
           $1, $2, $3, $4, $5::jsonb, $6::text[],
           $7, $8, $9, COALESCE($10::timestamptz, NOW()), $11::timestamptz, $12::timestamptz,
           $13, $14::timestamptz, $15::jsonb
         )
         ON CONFLICT (tenant_id, object_id) DO UPDATE SET
           type_name = EXCLUDED.type_name,
           display_name = EXCLUDED.display_name,
           properties = EXCLUDED.properties,
           acl_roles = EXCLUDED.acl_roles,
           version = EXCLUDED.version,
           canonical_id = EXCLUDED.canonical_id,
           source_system = EXCLUDED.source_system,
           valid_at = EXCLUDED.valid_at,
           invalid_at = EXCLUDED.invalid_at,
           expired_at = EXCLUDED.expired_at,
           git_commit_sha = EXCLUDED.git_commit_sha,
           updated_at = EXCLUDED.updated_at,
           metadata = EXCLUDED.metadata`,
        [
          parsed.tenant_id,
          parsed.object_id,
          parsed.type_name,
          parsed.display_name,
          JSON.stringify(parsed.properties),
          parsed.acl_roles,
          parsed.version,
          parsed.canonical_id ?? null,
          parsed.source_system ?? null,
          parsed.valid_at ?? null,
          parsed.invalid_at ?? null,
          parsed.expired_at ?? null,
          parsed.git_commit_sha ?? null,
          parsed.updated_at,
          JSON.stringify(parsed.metadata),
        ],
      );
    });
    return parsed;
  }

  public async getObject(
    ctx: OntologyContext,
    objectId: string,
    opts?: { asOf?: string | null },
  ): Promise<ObjectInstance | null> {
    return this.withTenantTransaction(ctx.tenantId, async (client) => {
      const sql = opts?.asOf
        ? `SELECT tenant_id, object_id, type_name, display_name, properties, acl_roles,
                  version, canonical_id, source_system, valid_at, invalid_at, expired_at,
                  git_commit_sha, updated_at, metadata
             FROM ontology_objects
            WHERE tenant_id = $1 AND object_id = $2
              AND valid_at <= $3::timestamptz
              AND (invalid_at IS NULL OR invalid_at > $3::timestamptz)`
        : `SELECT tenant_id, object_id, type_name, display_name, properties, acl_roles,
                  version, canonical_id, source_system, valid_at, invalid_at, expired_at,
                  git_commit_sha, updated_at, metadata
             FROM ontology_objects
            WHERE tenant_id = $1 AND object_id = $2
              AND invalid_at IS NULL`;
      const params = opts?.asOf ? [ctx.tenantId, objectId, opts.asOf] : [ctx.tenantId, objectId];
      const res = await client.query<Record<string, unknown>>(sql, params);
      const row = res.rows[0];
      if (!row) return null;
      const candidate = ObjectInstanceSchema.parse({
        tenant_id: row["tenant_id"],
        object_id: row["object_id"],
        type_name: row["type_name"],
        display_name: row["display_name"],
        properties: row["properties"] ?? {},
        acl_roles: row["acl_roles"] ?? ["admin"],
        version: row["version"] ?? 1,
        canonical_id: row["canonical_id"] ?? null,
        source_system: row["source_system"] ?? null,
        valid_at: row["valid_at"] ? String(row["valid_at"]) : null,
        invalid_at: row["invalid_at"] ? String(row["invalid_at"]) : null,
        expired_at: row["expired_at"] ? String(row["expired_at"]) : null,
        git_commit_sha: row["git_commit_sha"] ? String(row["git_commit_sha"]) : null,
        updated_at: row["updated_at"] ? String(row["updated_at"]) : new Date().toISOString(),
        metadata: row["metadata"] ?? {},
      });
      if (!ctx.canAccessRoles(candidate.acl_roles)) return null;
      return candidate;
    });
  }

  public async upsertLink(ctx: OntologyContext, link: ObjectLink): Promise<ObjectLink> {
    const parsed = ObjectLinkSchema.parse(link);
    if (parsed.tenant_id !== ctx.tenantId) {
      throw new Error("Tenant mismatch in PostgresOntologyStore.upsertLink.");
    }
    await this.withTenantTransaction(ctx.tenantId, async (client) => {
      await client.query(
        `INSERT INTO ontology_links (
           tenant_id, link_id, link_name, source_id, target_id, properties, acl_roles,
           weight, valid_at, invalid_at, expired_at, git_commit_sha
         ) VALUES (
           $1, $2, $3, $4, $5, $6::jsonb, $7::text[],
           $8, COALESCE($9::timestamptz, NOW()), $10::timestamptz, $11::timestamptz, $12
         )
         ON CONFLICT (tenant_id, link_id) DO UPDATE SET
           link_name = EXCLUDED.link_name,
           source_id = EXCLUDED.source_id,
           target_id = EXCLUDED.target_id,
           properties = EXCLUDED.properties,
           acl_roles = EXCLUDED.acl_roles,
           weight = EXCLUDED.weight,
           valid_at = EXCLUDED.valid_at,
           invalid_at = EXCLUDED.invalid_at,
           expired_at = EXCLUDED.expired_at,
           git_commit_sha = EXCLUDED.git_commit_sha`,
        [
          parsed.tenant_id,
          parsed.link_id,
          parsed.link_name,
          parsed.source_id,
          parsed.target_id,
          JSON.stringify(parsed.properties),
          parsed.acl_roles,
          parsed.weight,
          parsed.valid_at ?? null,
          parsed.invalid_at ?? null,
          parsed.expired_at ?? null,
          parsed.git_commit_sha ?? null,
        ],
      );
    });
    return parsed;
  }

  public async close(): Promise<void> {
    await this.pool.end?.();
  }
}
