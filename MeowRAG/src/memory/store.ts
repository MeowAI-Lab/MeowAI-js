/**
 * Multi-replica-compatible 4-scope bi-temporal Memory Store + Atomic Right-to-be-Forgotten.
 * Uses Node.js 24+ built-in `node:sqlite` (`DatabaseSync`).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import type { RequestContext } from "../domain/context.js";
import { TenantAccessDeniedError } from "../domain/errors.js";
import { tokenizeCjkAndWords } from "../gateway/mock-provider.js";
import { MemoryWriteGate } from "./write-gate.js";

export type MemoryScope = "session" | "user:" | "app:" | "temp:";

export interface MemoryRecord {
  memory_id: string;
  tenant_id: string;
  scope: MemoryScope;
  owner_id: string;
  key: string;
  content: string;
  version: number;
  superseded_by: string | null;
  valid_from: Date;
  valid_to: Date | null;
  created_at: Date;
}

export interface ForgetReceipt {
  readonly tenant_id: string;
  readonly owner_id: string;
  readonly deleted_db_rows: number;
  readonly deleted_cache_keys: number;
  readonly executed_at: Date;
}

const MEMORY_DDL = `
CREATE TABLE IF NOT EXISTS user_memories (
    tenant_id     TEXT NOT NULL,
    memory_id     TEXT NOT NULL,
    scope         TEXT NOT NULL,
    owner_id      TEXT NOT NULL,
    mem_key       TEXT NOT NULL,
    content       TEXT NOT NULL,
    version       INTEGER NOT NULL,
    superseded_by TEXT,
    valid_from    TEXT NOT NULL,
    valid_to      TEXT,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, memory_id)
);
CREATE INDEX IF NOT EXISTS idx_mem_tenant_scope_owner
    ON user_memories (tenant_id, scope, owner_id, mem_key);
`;

interface RawMemoryRow {
  tenant_id: string;
  memory_id: string;
  scope: MemoryScope;
  owner_id: string;
  mem_key: string;
  content: string;
  version: number | bigint;
  superseded_by: string | null;
  valid_from: string;
  valid_to: string | null;
  created_at: string;
}

export class PersistentMemoryStore {
  private readonly db: DatabaseSync;
  private readonly writeGate: MemoryWriteGate;

  public constructor(dbPath = ":memory:", options: { writeGate?: MemoryWriteGate } = {}) {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA busy_timeout = 5000;");
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec(MEMORY_DDL);
    this.writeGate = options.writeGate ?? new MemoryWriteGate();
  }

  public close(): void {
    this.db.close();
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public async upsertMemory(
    ctx: RequestContext,
    params: {
      scope: MemoryScope;
      content: string;
      key?: string;
      ownerId?: string | null;
      validFrom?: Date | null;
      validTo?: Date | null;
    },
  ): Promise<MemoryRecord | null> {
    if (
      params.scope === "app:" &&
      !ctx.acl_roles.has("admin") &&
      !ctx.acl_roles.has("editor")
    ) {
      throw new TenantAccessDeniedError(
        "Admin or editor role is required to write 'app:' scope memories.",
      );
    }
    const expectedSelfOwner = params.scope === "temp:" ? ctx.run_id : ctx.user_id;
    if (
      params.ownerId != null &&
      params.ownerId !== expectedSelfOwner &&
      !ctx.acl_roles.has("admin")
    ) {
      throw new TenantAccessDeniedError(
        "Admin role is required to write memories for another ownerId.",
      );
    }
    const decision = await this.writeGate.evaluate(params.content, { scope: params.scope });
    if (!decision.allowed) return null;

    const resolvedOwner = params.ownerId ?? expectedSelfOwner;
    const memKey = params.key ?? "default";
    const now = new Date();
    const vf = params.validFrom ?? now;

    this.db.exec("BEGIN IMMEDIATE");
    try {
      const prev = this.db
        .prepare(
          `
          SELECT memory_id, version FROM user_memories
          WHERE tenant_id = ? AND scope = ? AND owner_id = ? AND mem_key = ?
            AND superseded_by IS NULL
          ORDER BY version DESC LIMIT 1
          `,
        )
        .get(ctx.tenant_id, params.scope, resolvedOwner, memKey) as
        | { memory_id: string; version: number | bigint }
        | undefined;

      const nextVersion = prev ? Number(prev.version) + 1 : 1;
      const newRec: MemoryRecord = {
        memory_id: `mem_${crypto.randomBytes(6).toString("hex")}`,
        tenant_id: ctx.tenant_id,
        scope: params.scope,
        owner_id: resolvedOwner,
        key: memKey,
        content: decision.cleaned_content,
        version: nextVersion,
        superseded_by: null,
        valid_from: vf,
        valid_to: params.validTo ?? null,
        created_at: now,
      };

      if (prev) {
        this.db
          .prepare(
            `
            UPDATE user_memories
            SET superseded_by = ?, valid_to = COALESCE(valid_to, ?)
            WHERE tenant_id = ? AND memory_id = ?
            `,
          )
          .run(newRec.memory_id, vf.toISOString(), ctx.tenant_id, prev.memory_id);
      }

      this.db
        .prepare(
          `
          INSERT INTO user_memories (
              tenant_id, memory_id, scope, owner_id, mem_key, content,
              version, superseded_by, valid_from, valid_to, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
          `,
        )
        .run(
          newRec.tenant_id,
          newRec.memory_id,
          newRec.scope,
          newRec.owner_id,
          newRec.key,
          newRec.content,
          newRec.version,
          newRec.valid_from.toISOString(),
          newRec.valid_to ? newRec.valid_to.toISOString() : null,
          newRec.created_at.toISOString(),
        );
      this.db.exec("COMMIT");
      return newRec;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  public async queryMemories(
    ctx: RequestContext,
    options: {
      query?: string;
      scopes?: readonly MemoryScope[];
      ownerId?: string | null;
      asOf?: Date | null;
      limit?: number;
    } = {},
  ): Promise<MemoryRecord[]> {
    const scopes = options.scopes ?? ["user:", "app:"];
    const isTempOnly = scopes.length === 1 && scopes[0] === "temp:";
    const expectedSelfOwner = isTempOnly ? ctx.run_id : ctx.user_id;
    if (
      options.ownerId != null &&
      options.ownerId !== expectedSelfOwner &&
      options.ownerId !== ctx.user_id &&
      !ctx.acl_roles.has("admin")
    ) {
      throw new TenantAccessDeniedError(
        "Admin role is required to query memories for another ownerId.",
      );
    }
    const resolvedOwner = options.ownerId ?? expectedSelfOwner;
    const refTime = (options.asOf ?? new Date()).toISOString();
    const limit = options.limit ?? 10;
    const placeholders = scopes.map(() => "?").join(",");

    const rows = this.db
      .prepare(
        `
        SELECT * FROM user_memories
        WHERE tenant_id = ?
          AND scope IN (${placeholders})
          AND (scope = 'app:' OR owner_id = ?)
          AND superseded_by IS NULL
          AND valid_from <= ?
          AND (valid_to IS NULL OR valid_to > ?)
        ORDER BY created_at DESC
        `,
      )
      .all(ctx.tenant_id, ...scopes, resolvedOwner, refTime, refTime) as unknown as RawMemoryRow[];

    const records: MemoryRecord[] = rows.map((r) => ({
      memory_id: r.memory_id,
      tenant_id: r.tenant_id,
      scope: r.scope,
      owner_id: r.owner_id,
      key: r.mem_key,
      content: r.content,
      version: Number(r.version),
      superseded_by: r.superseded_by,
      valid_from: new Date(r.valid_from),
      valid_to: r.valid_to ? new Date(r.valid_to) : null,
      created_at: new Date(r.created_at),
    }));

    const q = (options.query ?? "").trim();
    if (!q) return records.slice(0, limit);

    const qTokens = new Set(tokenizeCjkAndWords(q));
    const scored = records.map((rec) => {
      const cTokens = new Set(tokenizeCjkAndWords(rec.content));
      let shared = 0;
      for (const t of qTokens) {
        if (cTokens.has(t)) shared += 1;
      }
      return { overlap: shared / Math.max(1, qTokens.size), rec };
    });
    scored.sort((a, b) => b.overlap - a.overlap);
    return scored.slice(0, limit).map((s) => s.rec);
  }

  public async clearTempScope(ctx: RequestContext): Promise<number> {
    const res = this.db
      .prepare(
        "DELETE FROM user_memories WHERE tenant_id = ? AND scope = 'temp:' AND owner_id = ?",
      )
      .run(ctx.tenant_id, ctx.run_id);
    return Number(res.changes);
  }

  public async forgetOwner(
    ctx: RequestContext,
    options: { ownerId?: string | null } = {},
  ): Promise<ForgetReceipt> {
    if (options.ownerId && options.ownerId !== ctx.user_id && !ctx.acl_roles.has("admin")) {
      throw new TenantAccessDeniedError(
        "Admin role is required to forget another user's memories.",
      );
    }
    const targetOwner = options.ownerId ?? ctx.user_id;
    const res = this.db
      .prepare(
        "DELETE FROM user_memories WHERE tenant_id = ? AND owner_id = ? AND scope != 'app:'",
      )
      .run(ctx.tenant_id, targetOwner);
    return {
      tenant_id: ctx.tenant_id,
      owner_id: targetOwner,
      deleted_db_rows: Number(res.changes),
      deleted_cache_keys: 0,
      executed_at: new Date(),
    };
  }

  public dumpAuditSnapshot(tenantId: string): string {
    const rows = this.db
      .prepare(
        "SELECT memory_id, scope, owner_id, version, superseded_by FROM user_memories WHERE tenant_id = ?",
      )
      .all(tenantId);
    return JSON.stringify(rows);
  }
}
