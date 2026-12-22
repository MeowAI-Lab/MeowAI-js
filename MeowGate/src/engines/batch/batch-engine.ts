/**
 * Engine 4: Dual-Track Batch Engine (Online Micro-Batch + 50% Batch API + TOON + WorkflowJournal + DLQ).
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { Rational, canonicalizeJcs } from "@meowai/core";

import {
  MeowGateError,
  ModelRefusalError,
  PolicyDeniedError,
  TenantAccessDeniedError,
  TerminalBusinessError,
} from "../../domain/errors.js";
import {
  type BatchItemRequest,
  type BatchItemResult,
  type BatchJobRecord,
  BatchJobStatus,
  type ProviderName,
  createBatchItemResult,
} from "../../domain/models.js";
import { sha256Hex } from "../../domain/ports.js";
import type { ProviderBatchProtocol } from "../../domain/protocols.js";

const ACTIVE_JOURNAL_LOCKS = new Set<string>();
const SAFE_RUN_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const MAX_OFFLINE_OWNERS = 10_000;

class AsyncSemaphore {
  private permits: number;
  private readonly waiters: Array<() => void> = [];

  public constructor(permits: number) {
    this.permits = Math.max(1, permits);
  }

  public async acquire(): Promise<void> {
    if (this.permits > 0) {
      this.permits -= 1;
      return;
    }
    await new Promise<void>((resolve) => {
      this.waiters.push(resolve);
    });
  }

  public release(): void {
    const next = this.waiters.shift();
    if (next) {
      next();
    } else {
      this.permits += 1;
    }
  }
}

export class ToonMicroBatchCodec {
  /**
   * TOON (Token-Oriented Object Notation) compact tabular encoder + exact-once coverage auditor.
   */
  public static encode(
    items: readonly BatchItemRequest[],
    options: { fields: readonly string[] },
  ): string {
    const cols = ["item_id", ...options.fields];
    const header = `items[${items.length}]{${cols.join(",")}}:`;
    const rows: string[] = [header];
    for (const it of items) {
      const vals = [
        it.item_id,
        ...options.fields.map((f) =>
          String(it.payload[f] ?? "")
            .replace(/\n/g, " ")
            .replace(/,/g, ";"),
        ),
      ];
      rows.push(vals.join(","));
    }
    return rows.join("\n");
  }

  public static verifyExactOnceCoverage(options: {
    expectedIds: readonly string[];
    returnedRecords: ReadonlyArray<Record<string, unknown>>;
  }): [boolean, string[]] {
    const seenList = options.returnedRecords.map((r) => String(r["item_id"] ?? ""));
    const seenSet = new Set(seenList);
    const expSet = new Set(options.expectedIds);
    const errors: string[] = [];
    if (seenList.length !== seenSet.size) {
      errors.push("DUPLICATE_ITEM_ID");
    }
    const missing = [...expSet].filter((id) => !seenSet.has(id)).sort();
    const extra = [...seenSet].filter((id) => !expSet.has(id)).sort();
    if (missing.length > 0) {
      errors.push(`MISSING_IDS:${JSON.stringify(missing)}`);
    }
    if (extra.length > 0) {
      errors.push(`UNEXPECTED_IDS:${JSON.stringify(extra)}`);
    }
    return [errors.length === 0, errors];
  }
}

export class WorkflowJournal {
  /**
   * Zero-dependency crash-resumable batch journal with O_CREAT|O_EXCL, exclusive lock & SHA-256 semantic keys.
   */
  public readonly journal_dir: string;
  public readonly run_id: string;
  public readonly journal_path: string;
  public readonly manifest_path: string;
  public readonly lock_path: string;
  private lockDb: DatabaseSync | null = null;

  public constructor(journalDir: string, runId: string) {
    if (!SAFE_RUN_ID_RE.test(runId)) {
      throw new TerminalBusinessError(
        `Invalid run_id '${runId}': must match ${SAFE_RUN_ID_RE.source}`,
        { errorCode: "INVALID_RUN_ID" },
      );
    }
    this.journal_dir = path.resolve(journalDir);
    fs.mkdirSync(this.journal_dir, { recursive: true });
    this.run_id = runId;
    this.journal_path = path.join(this.journal_dir, `${runId}.journal.jsonl`);
    this.manifest_path = path.join(this.journal_dir, `${runId}.manifest.json`);
    this.lock_path = path.join(this.journal_dir, `${runId}.lock`);
  }

  public static semanticKey(options: {
    kind: string;
    itemId: string;
    payload: Record<string, unknown>;
    schemaVersion?: string;
  }): string {
    return sha256Hex({
      kind: options.kind,
      item_id: options.itemId,
      payload: options.payload,
      v: options.schemaVersion ?? "v1",
    });
  }

  public acquireExclusiveLock(): void {
    if (ACTIVE_JOURNAL_LOCKS.has(this.lock_path)) {
      throw new TerminalBusinessError(
        `Concurrent duplicate resume blocked for run_id='${this.run_id}'.`,
        { errorCode: "JOURNAL_LOCK_CONFLICT" },
      );
    }
    let db: DatabaseSync | null = null;
    try {
      db = new DatabaseSync(this.lock_path);
      db.exec("PRAGMA busy_timeout = 0;");
      db.exec("CREATE TABLE IF NOT EXISTS _journal_lock (id INTEGER PRIMARY KEY);");
      db.exec("BEGIN EXCLUSIVE;");
      ACTIVE_JOURNAL_LOCKS.add(this.lock_path);
      this.lockDb = db;
    } catch {
      if (db !== null) {
        try {
          db.close();
        } catch {
          // ignore close error
        }
      }
      throw new TerminalBusinessError(
        `Concurrent duplicate resume blocked for run_id='${this.run_id}'.`,
        { errorCode: "JOURNAL_LOCK_CONFLICT" },
      );
    }
  }

  public releaseExclusiveLock(): void {
    if (this.lockDb !== null) {
      const db = this.lockDb;
      this.lockDb = null;
      try {
        db.exec("COMMIT;");
      } catch {
        try {
          db.exec("ROLLBACK;");
        } catch {
          // ignore rollback error
        }
      } finally {
        try {
          db.close();
        } finally {
          ACTIVE_JOURNAL_LOCKS.delete(this.lock_path);
        }
      }
    }
  }

  public reserveNewRunAtomic(metadata: Record<string, unknown>): void {
    const flags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY;
    const fd = fs.openSync(this.manifest_path, flags, 0o600);
    try {
      fs.writeFileSync(fd, canonicalizeJcs(metadata), "utf8");
    } finally {
      fs.closeSync(fd);
    }
  }

  public writeManifestAtomic(metadata: Record<string, unknown>): void {
    const tmp = `${this.manifest_path}.tmp`;
    fs.writeFileSync(tmp, canonicalizeJcs(metadata), "utf8");
    fs.renameSync(tmp, this.manifest_path);
  }

  public loadCompleted(): Map<string, BatchItemResult> {
    if (!fs.existsSync(this.journal_path)) {
      return new Map();
    }
    const done = new Map<string, BatchItemResult>();
    const content = fs.readFileSync(this.journal_path, "utf8");
    const nonEmptyLines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
    for (let i = 0; i < nonEmptyLines.length; i += 1) {
      const line = nonEmptyLines[i]!;
      let row: { semantic_key: string; result: BatchItemResult };
      try {
        row = JSON.parse(line) as { semantic_key: string; result: BatchItemResult };
      } catch (err) {
        // Tolerate a torn/truncated trailing JSONL line from a mid-write crash.
        if (i === nonEmptyLines.length - 1) {
          break;
        }
        throw err;
      }
      if (!row || typeof row !== "object" || !row.result || typeof row.result !== "object") {
        if (i === nonEmptyLines.length - 1) {
          break;
        }
        continue;
      }
      done.set(
        String(row.semantic_key),
        createBatchItemResult({
          item_id: row.result.item_id,
          ok: row.result.ok,
          from_journal: true,
          data: row.result.data,
          error_code: row.result.error_code,
          error_message: row.result.error_message,
          dlq: row.result.dlq,
        }),
      );
    }
    return done;
  }

  public appendResult(semanticKey: string, result: BatchItemResult): void {
    const line = `${canonicalizeJcs({ semantic_key: semanticKey, result })}\n`;
    fs.appendFileSync(this.journal_path, line, "utf8");
  }
}

export class IngestCommitCoordinator {
  public readonly committed_order: string[] = [];

  public async runOrderedCommits(options: {
    items: readonly BatchItemRequest[];
    prepareFn: (item: BatchItemRequest) => Promise<Record<string, unknown>>;
    commitFn: (itemId: string, artifact: Record<string, unknown>) => Promise<void>;
    maxConcurrency?: number;
  }): Promise<string[]> {
    const sem = new AsyncSemaphore(Math.max(1, options.maxConcurrency ?? 8));
    const prepared = await Promise.all(
      options.items.map(async (it): Promise<[string, Record<string, unknown>]> => {
        await sem.acquire();
        try {
          return [it.item_id, await options.prepareFn(it)];
        } finally {
          sem.release();
        }
      }),
    );
    for (const [itemId, artifact] of prepared) {
      await options.commitFn(itemId, artifact);
      this.committed_order.push(itemId);
    }
    return [...this.committed_order];
  }
}

export interface BatchCostRecommendation {
  readonly recommended_track: string;
  readonly online_cached_usd: Rational;
  readonly offline_batch_usd: Rational;
  readonly reason: string;
}

export class BatchVsCachedCostAdvisor {
  public static recommend(options: {
    itemCount: number;
    sharedPrefixTokens: number;
    perItemDynamicTokens: number;
    perItemOutputTokens: number;
    inputPer1mUsd: Rational;
    cacheReadPer1mUsd: Rational;
    outputPer1mUsd: Rational;
    slaHours?: number;
  }): BatchCostRecommendation {
    const n = Math.max(1, options.itemCount);
    const slaHours = options.slaHours ?? 24.0;
    const onlinePrefix = Rational.of(options.sharedPrefixTokens, 1_000_000).mul(
      options.inputPer1mUsd.add(Rational.of(n - 1).mul(options.cacheReadPer1mUsd)),
    );
    const onlineDyn = Rational.of(n * options.perItemDynamicTokens, 1_000_000).mul(
      options.inputPer1mUsd,
    );
    const onlineOut = Rational.of(n * options.perItemOutputTokens, 1_000_000).mul(
      options.outputPer1mUsd,
    );
    const onlineTotal = onlinePrefix.add(onlineDyn).add(onlineOut);

    const batchIn = Rational.of(
      n * (options.sharedPrefixTokens + options.perItemDynamicTokens),
      1_000_000,
    ).mul(options.inputPer1mUsd);
    const batchOut = Rational.of(n * options.perItemOutputTokens, 1_000_000).mul(
      options.outputPer1mUsd,
    );
    const offlineTotal = batchIn.add(batchOut).mul(Rational.of(1, 2));

    if (slaHours < 4.0) {
      return Object.freeze({
        recommended_track: "online_cached_micro_batch",
        online_cached_usd: onlineTotal,
        offline_batch_usd: offlineTotal,
        reason: `SLA (${slaHours}h) tighter than 24h Batch SLA; use online cached micro-batch.`,
      });
    }
    if (onlineTotal.lt(offlineTotal)) {
      return Object.freeze({
        recommended_track: "online_cached_micro_batch",
        online_cached_usd: onlineTotal,
        offline_batch_usd: offlineTotal,
        reason:
          "Large shared prefix hits 0.1x Prompt Cache, beating 0.5x Batch API without cache locality!",
      });
    }
    return Object.freeze({
      recommended_track: "offline_batch_50pct",
      online_cached_usd: onlineTotal,
      offline_batch_usd: offlineTotal,
      reason: "Dynamic/output tokens dominate; 50%-discount Offline Batch API wins on unit cost.",
    });
  }
}

export interface OnlineBatchReport {
  readonly run_id: string;
  readonly total_items: number;
  readonly succeeded: number;
  readonly failed: number;
  readonly resumed_from_journal: number;
  readonly results: readonly BatchItemResult[];
  readonly dlq_items: readonly BatchItemResult[];
}

function isBatchNotFoundError(err: unknown): boolean {
  return err instanceof Error && err.message.startsWith("Unknown batch_id");
}

function extractRemoteBatchId(record: BatchJobRecord): string {
  const raw = record.metadata["remote_batch_id"] ?? record.metadata["remote_batch_name"];
  return typeof raw === "string" ? raw.trim() : "";
}

export class DualTrackBatchEngine {
  private readonly journalRoot: string;
  private readonly offline: Map<ProviderName, ProviderBatchProtocol>;
  public readonly max_concurrency: number;
  private db: DatabaseSync | null = null;
  private readonly offlineOwners = new Map<string, Set<string>>();

  public constructor(options: {
    journalRoot: string;
    offlineProviders?: ReadonlyMap<ProviderName, ProviderBatchProtocol> | Partial<Record<ProviderName, ProviderBatchProtocol>> | null;
    maxConcurrency?: number;
    sqlitePath?: string | null;
  }) {
    this.journalRoot = path.resolve(options.journalRoot);
    fs.mkdirSync(this.journalRoot, { recursive: true });
    this.offline = new Map();
    if (options.offlineProviders instanceof Map) {
      for (const [k, v] of options.offlineProviders.entries()) {
        this.offline.set(k, v);
      }
    } else if (options.offlineProviders) {
      for (const [k, v] of Object.entries(options.offlineProviders)) {
        if (v !== undefined) {
          this.offline.set(k as ProviderName, v);
        }
      }
    }
    this.max_concurrency = Math.max(1, options.maxConcurrency ?? 8);

    if (options.sqlitePath !== undefined && options.sqlitePath !== null && options.sqlitePath !== "") {
      const pathStr = String(options.sqlitePath);
      if (pathStr !== ":memory:") {
        fs.mkdirSync(path.dirname(path.resolve(pathStr)), { recursive: true });
      }
      const conn = new DatabaseSync(pathStr);
      conn.exec("PRAGMA busy_timeout = 5000;");
      if (pathStr !== ":memory:") {
        conn.exec("PRAGMA journal_mode = WAL;");
      }
      conn.exec(`
        CREATE TABLE IF NOT EXISTS offline_batch_jobs (
          tenant_id TEXT NOT NULL DEFAULT 'tenant_default',
          provider TEXT NOT NULL,
          batch_id TEXT NOT NULL,
          remote_batch_id TEXT NOT NULL DEFAULT '',
          record_json TEXT NOT NULL,
          results_json TEXT NOT NULL,
          PRIMARY KEY (tenant_id, provider, batch_id)
        );
      `);
      // Inspect columns and PRIMARY KEY composition; migrate atomically inside BEGIN IMMEDIATE ... COMMIT.
      const cols = conn.prepare("PRAGMA table_info(offline_batch_jobs)").all() as Array<
        Record<string, unknown>
      >;
      const hasTenantId = cols.some((c) => c["name"] === "tenant_id");
      const hasRemoteBatchId = cols.some((c) => c["name"] === "remote_batch_id");
      const pkCols = cols
        .filter((c) => Number(c["pk"] ?? 0) > 0)
        .sort((a, b) => Number(a["pk"]) - Number(b["pk"]))
        .map((c) => String(c["name"]));
      const pkMatches =
        pkCols.length === 3 &&
        pkCols[0] === "tenant_id" &&
        pkCols[1] === "provider" &&
        pkCols[2] === "batch_id";

      if (!hasTenantId || !pkMatches) {
        const tenantExpr = hasTenantId ? "tenant_id" : "'tenant_default'";
        const remoteExpr = hasRemoteBatchId ? "remote_batch_id" : "''";
        conn.exec("BEGIN IMMEDIATE;");
        try {
          conn.exec(`
            DROP TABLE IF EXISTS offline_batch_jobs_v2;
            CREATE TABLE offline_batch_jobs_v2 (
              tenant_id TEXT NOT NULL DEFAULT 'tenant_default',
              provider TEXT NOT NULL,
              batch_id TEXT NOT NULL,
              remote_batch_id TEXT NOT NULL DEFAULT '',
              record_json TEXT NOT NULL,
              results_json TEXT NOT NULL,
              PRIMARY KEY (tenant_id, provider, batch_id)
            );
            INSERT INTO offline_batch_jobs_v2(tenant_id, provider, batch_id, remote_batch_id, record_json, results_json)
            SELECT ${tenantExpr}, provider, batch_id, ${remoteExpr}, record_json, results_json FROM offline_batch_jobs;
            DROP TABLE offline_batch_jobs;
            ALTER TABLE offline_batch_jobs_v2 RENAME TO offline_batch_jobs;
          `);
          conn.exec("COMMIT;");
        } catch (err) {
          try {
            conn.exec("ROLLBACK;");
          } catch {
            // ignore rollback error
          }
          throw err;
        }
      } else if (!hasRemoteBatchId) {
        conn.exec("BEGIN IMMEDIATE;");
        try {
          conn.exec(
            "ALTER TABLE offline_batch_jobs ADD COLUMN remote_batch_id TEXT NOT NULL DEFAULT '';",
          );
          conn.exec("COMMIT;");
        } catch (err) {
          try {
            conn.exec("ROLLBACK;");
          } catch {
            // ignore rollback error
          }
          throw err;
        }
      }
      this.db = conn;
      this.rehydratePersistedBatches();
    }
  }

  private rehydratePersistedBatches(): void {
    if (this.db === null) {
      return;
    }
    const rows = this.db
      .prepare(
        "SELECT tenant_id, provider, batch_id, remote_batch_id, record_json FROM offline_batch_jobs",
      )
      .all() as Array<Record<string, unknown>>;
    for (const row of rows) {
      const tenantId = String(row["tenant_id"] ?? "tenant_default");
      const provider = String(row["provider"] ?? "") as ProviderName;
      const batchId = String(row["batch_id"] ?? "");
      if (!provider || !batchId) continue;

      this.recordOfflineOwner(provider, batchId, tenantId);

      let remoteId = String(row["remote_batch_id"] ?? "").trim();
      if (!remoteId) {
        try {
          const parsedRec = JSON.parse(String(row["record_json"] ?? "{}")) as BatchJobRecord;
          if (parsedRec && typeof parsedRec === "object" && parsedRec.metadata) {
            remoteId = extractRemoteBatchId(parsedRec);
            if (remoteId) {
              this.db
                .prepare(
                  "UPDATE offline_batch_jobs SET remote_batch_id = ? WHERE tenant_id = ? AND provider = ? AND batch_id = ?",
                )
                .run(remoteId, tenantId, provider, batchId);
            }
          }
        } catch {
          // ignore malformed legacy JSON during rehydration
        }
      }
      if (remoteId) {
        const adapter = this.offline.get(provider);
        adapter?.rehydrateRemoteBatchId?.(this.scopedAdapterBatchId(tenantId, batchId), remoteId);
      }
    }
  }

  private ensureRemoteIdRehydrated(
    tenantId: string,
    provider: ProviderName,
    batchId: string,
    adapter: ProviderBatchProtocol,
  ): void {
    if (this.db === null || typeof adapter.rehydrateRemoteBatchId !== "function") {
      return;
    }
    const row = this.db
      .prepare(
        "SELECT remote_batch_id, record_json FROM offline_batch_jobs WHERE tenant_id = ? AND provider = ? AND batch_id = ?",
      )
      .get(tenantId, provider, batchId) as Record<string, unknown> | undefined;
    if (!row) return;
    let remoteId = String(row["remote_batch_id"] ?? "").trim();
    if (!remoteId) {
      try {
        const parsedRec = JSON.parse(String(row["record_json"] ?? "{}")) as BatchJobRecord;
        if (parsedRec && typeof parsedRec === "object" && parsedRec.metadata) {
          remoteId = extractRemoteBatchId(parsedRec);
        }
      } catch {
        // ignore
      }
    }
    if (remoteId) {
      adapter.rehydrateRemoteBatchId(this.scopedAdapterBatchId(tenantId, batchId), remoteId);
    }
  }

  public close(): void {
    if (this.db !== null) {
      this.db.close();
      this.db = null;
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  private recordOfflineOwner(provider: ProviderName, batchId: string, tenantId: string): void {
    const ownerKey = `${provider}\0${batchId}`;
    let owners = this.offlineOwners.get(ownerKey);
    if (!owners) {
      if (this.offlineOwners.size >= MAX_OFFLINE_OWNERS) {
        const oldest = this.offlineOwners.keys().next().value;
        if (oldest !== undefined) {
          this.offlineOwners.delete(oldest);
        }
      }
      owners = new Set();
      this.offlineOwners.set(ownerKey, owners);
    }
    owners.add(tenantId);
  }

  private scopedAdapterBatchId(tenantId: string, batchId: string): string {
    return `${sha256Hex(tenantId).slice(0, 16)}_${batchId}`;
  }

  private assertTenantBatchAccess(
    tenantId: string,
    provider: ProviderName,
    batchId: string,
  ): void {
    const owners = this.offlineOwners.get(`${provider}\0${batchId}`);
    if (owners && owners.has(tenantId)) {
      return;
    }
    if (this.db !== null) {
      const ownRow = this.db
        .prepare(
          "SELECT 1 FROM offline_batch_jobs WHERE tenant_id = ? AND provider = ? AND batch_id = ?",
        )
        .get(tenantId, provider, batchId);
      if (ownRow !== undefined) {
        this.recordOfflineOwner(provider, batchId, tenantId);
        return;
      }
    }
    throw new TenantAccessDeniedError(
      `Tenant '${tenantId}' does not own or have access to batch '${batchId}'.`,
    );
  }

  private saveOfflineBatch(
    tenantId: string,
    provider: ProviderName,
    record: BatchJobRecord,
    results: readonly BatchItemResult[],
  ): void {
    if (this.db === null) {
      return;
    }
    const remoteId = extractRemoteBatchId(record);
    this.db
      .prepare(
        `
        INSERT INTO offline_batch_jobs(tenant_id, provider, batch_id, remote_batch_id, record_json, results_json)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(tenant_id, provider, batch_id) DO UPDATE SET
          remote_batch_id = CASE
            WHEN excluded.remote_batch_id <> '' THEN excluded.remote_batch_id
            ELSE offline_batch_jobs.remote_batch_id
          END,
          record_json = excluded.record_json,
          results_json = excluded.results_json
        `,
      )
      .run(
        tenantId,
        provider,
        record.batch_id,
        remoteId,
        JSON.stringify(record),
        JSON.stringify(results),
      );
  }

  private updateOfflineBatchRecord(
    tenantId: string,
    provider: ProviderName,
    record: BatchJobRecord,
  ): void {
    if (this.db === null) {
      return;
    }
    const remoteId = extractRemoteBatchId(record);
    this.db
      .prepare(
        `
        INSERT INTO offline_batch_jobs(tenant_id, provider, batch_id, remote_batch_id, record_json, results_json)
        VALUES (?, ?, ?, ?, ?, '[]')
        ON CONFLICT(tenant_id, provider, batch_id) DO UPDATE SET
          remote_batch_id = CASE
            WHEN excluded.remote_batch_id <> '' THEN excluded.remote_batch_id
            ELSE offline_batch_jobs.remote_batch_id
          END,
          record_json = excluded.record_json
        `,
      )
      .run(tenantId, provider, record.batch_id, remoteId, JSON.stringify(record));
  }

  private updateOfflineBatchResults(
    tenantId: string,
    provider: ProviderName,
    batchId: string,
    results: readonly BatchItemResult[],
  ): void {
    if (this.db === null) {
      return;
    }
    this.db
      .prepare(
        `
        UPDATE offline_batch_jobs
        SET results_json = ?
        WHERE tenant_id = ? AND provider = ? AND batch_id = ?
        `,
      )
      .run(JSON.stringify(results), tenantId, provider, batchId);
  }

  private loadOfflineBatchRow(
    column: "record_json" | "results_json",
    tenantId: string,
    provider: ProviderName,
    batchId: string,
  ): string | null {
    if (this.db === null) {
      return null;
    }
    const row = this.db
      .prepare(
        `SELECT ${column} FROM offline_batch_jobs WHERE tenant_id = ? AND provider = ? AND batch_id = ?`,
      )
      .get(tenantId, provider, batchId) as Record<string, unknown> | undefined;
    return row ? String(row[column]) : null;
  }

  public async runOnlineBatch(options: {
    runId: string;
    items: readonly BatchItemRequest[];
    workerFn: (item: BatchItemRequest) => Promise<Record<string, unknown>>;
    schemaVersion?: string;
    maxItemRetries?: number;
    failFastOnError?: boolean;
  }): Promise<OnlineBatchReport> {
    const schemaVersion = options.schemaVersion ?? "v1";
    const maxItemRetries = options.maxItemRetries ?? 1;
    const failFastOnError = options.failFastOnError ?? false;

    const journal = new WorkflowJournal(this.journalRoot, options.runId);
    journal.acquireExclusiveLock();
    try {
      const completed = journal.loadCompleted();
      const indexed = options.items.map((item, origIdx) => [origIdx, item] as const);
      indexed.sort((a, b) => a[1].priority - b[1].priority || a[0] - b[0]);

      const sem = new AsyncSemaphore(this.max_concurrency);
      const resultsByIdx = new Map<number, BatchItemResult>();
      const dlq: BatchItemResult[] = [];
      let resumedCount = 0;

      const runItem = async (
        origIdx: number,
        item: BatchItemRequest,
      ): Promise<[number, string, BatchItemResult, boolean]> => {
        const skey = WorkflowJournal.semanticKey({
          kind: "online_batch",
          itemId: item.item_id,
          payload: item.payload,
          schemaVersion,
        });
        const existing = completed.get(skey);
        if (existing !== undefined) {
          return [origIdx, skey, existing, true];
        }

        await sem.acquire();
        try {
          let attempts = 0;
          for (;;) {
            try {
              const data = await options.workerFn(item);
              const res = createBatchItemResult({ item_id: item.item_id, ok: true, data });
              journal.appendResult(skey, res);
              return [origIdx, skey, res, false];
            } catch (err) {
              if (
                err instanceof TerminalBusinessError ||
                err instanceof PolicyDeniedError ||
                err instanceof ModelRefusalError
              ) {
                const res = createBatchItemResult({
                  item_id: item.item_id,
                  ok: false,
                  error_code: err.error_code,
                  error_message: err.message,
                  dlq: true,
                });
                return [origIdx, skey, res, false];
              }
              attempts += 1;
              if (attempts > maxItemRetries) {
                const code =
                  err instanceof MeowGateError
                    ? err.error_code
                    : err instanceof Error
                      ? err.name
                      : "Error";
                const msg = err instanceof Error ? err.message : String(err);
                const res = createBatchItemResult({
                  item_id: item.item_id,
                  ok: false,
                  error_code: code,
                  error_message: msg,
                  dlq: true,
                });
                return [origIdx, skey, res, false];
              }
            }
          }
        } finally {
          sem.release();
        }
      };

      // CRITICAL INVARIANT: Promise.allSettled so ALL in-flight paid sibling tasks flush to journal!
      const settled = await Promise.allSettled(
        indexed.map(([origIdx, item]) => runItem(origIdx, item)),
      );

      let firstErr: unknown = null;
      for (const out of settled) {
        if (out.status === "rejected") {
          firstErr ??= out.reason;
          continue;
        }
        const [origIdx, _skey, res, wasResumed] = out.value;
        if (wasResumed) {
          resumedCount += 1;
        } else if (!res.ok) {
          dlq.push(res);
        }
        resultsByIdx.set(origIdx, res);
      }

      const ordered: BatchItemResult[] = [];
      for (let i = 0; i < options.items.length; i += 1) {
        const r = resultsByIdx.get(i);
        if (r !== undefined) {
          ordered.push(r);
        }
      }
      const succeeded = ordered.filter((r) => r.ok).length;
      const failed = ordered.filter((r) => !r.ok).length;
      journal.writeManifestAtomic({
        run_id: options.runId,
        total: options.items.length,
        succeeded,
        failed,
        resumed: resumedCount,
      });

      if (firstErr !== null && failFastOnError) {
        throw firstErr;
      }
      if (failFastOnError && dlq.length > 0) {
        throw new TerminalBusinessError(
          `Batch '${options.runId}' encountered ${dlq.length} failed items (all ${succeeded} paid items flushed to journal).`,
          { errorCode: "BATCH_PARTIAL_FAIL" },
        );
      }

      return Object.freeze({
        run_id: options.runId,
        total_items: options.items.length,
        succeeded,
        failed,
        resumed_from_journal: resumedCount,
        results: Object.freeze(ordered),
        dlq_items: Object.freeze(dlq),
      });
    } finally {
      journal.releaseExclusiveLock();
    }
  }

  public async runToonMicroBatchWithBinarySplit(options: {
    items: readonly BatchItemRequest[];
    fields: readonly string[];
    batchCallFn: (
      toonText: string,
      items: readonly BatchItemRequest[],
    ) => Promise<Array<Record<string, unknown>>>;
  }): Promise<BatchItemResult[]> {
    if (options.items.length === 0) {
      return [];
    }
    const toonText = ToonMicroBatchCodec.encode(options.items, { fields: options.fields });
    const expectedIds = options.items.map((it) => it.item_id);
    try {
      const returned = await options.batchCallFn(toonText, options.items);
      const [ok, errs] = ToonMicroBatchCodec.verifyExactOnceCoverage({
        expectedIds,
        returnedRecords: returned,
      });
      if (ok) {
        const byId = new Map(returned.map((r) => [String(r["item_id"]), r]));
        return expectedIds.map((eid) =>
          createBatchItemResult({ item_id: eid, ok: true, data: byId.get(eid) ?? null }),
        );
      }
      throw new TerminalBusinessError(`Coverage violation: ${JSON.stringify(errs)}`, {
        errorCode: "TOON_COVERAGE_FAIL",
      });
    } catch (err) {
      if (options.items.length === 1) {
        const code =
          err instanceof MeowGateError ? err.error_code : err instanceof Error ? err.name : "Error";
        const msg = err instanceof Error ? err.message : String(err);
        return [
          createBatchItemResult({
            item_id: options.items[0]!.item_id,
            ok: false,
            error_code: code,
            error_message: msg,
            dlq: true,
          }),
        ];
      }
      const mid = Math.floor(options.items.length / 2);
      const left = await this.runToonMicroBatchWithBinarySplit({
        items: options.items.slice(0, mid),
        fields: options.fields,
        batchCallFn: options.batchCallFn,
      });
      const right = await this.runToonMicroBatchWithBinarySplit({
        items: options.items.slice(mid),
        fields: options.fields,
        batchCallFn: options.batchCallFn,
      });
      return [...left, ...right];
    }
  }

  public async submitOfflineBatch(options: {
    provider: ProviderName;
    batchId: string;
    model: string;
    items: readonly BatchItemRequest[];
    systemPrompt: string;
    jsonSchema?: Record<string, unknown> | null;
    tenantId?: string;
  }): Promise<BatchJobRecord> {
    const adapter = this.offline.get(options.provider);
    if (!adapter) {
      throw new TerminalBusinessError(
        `No offline Batch API provider registered for '${options.provider}'.`,
        { errorCode: "UNREGISTERED_BATCH_PROVIDER" },
      );
    }
    const tenantId = options.tenantId ?? "tenant_default";
    const adapterBatchId = this.scopedAdapterBatchId(tenantId, options.batchId);
    const rawRec = await adapter.startBatch({
      batchId: adapterBatchId,
      model: options.model,
      items: options.items,
      systemPrompt: options.systemPrompt,
      jsonSchema: options.jsonSchema ?? null,
    });
    const rec: BatchJobRecord = Object.freeze({
      ...rawRec,
      batch_id: options.batchId,
      metadata: {
        ...rawRec.metadata,
        tenant_id: tenantId,
      },
    });
    this.recordOfflineOwner(options.provider, options.batchId, tenantId);

    if (this.db !== null) {
      let resItems: BatchItemResult[] = [];
      // Only fetch results immediately when the batch is already completed; never throw on in_progress jobs!
      if (
        rec.status === BatchJobStatus.COMPLETED ||
        rec.status === BatchJobStatus.PARTIAL_FAILURE
      ) {
        try {
          resItems = await adapter.getBatchResults(adapterBatchId);
        } catch (err) {
          if (!isBatchNotFoundError(err)) {
            throw err;
          }
        }
      }
      this.saveOfflineBatch(tenantId, options.provider, rec, resItems);
    }
    return rec;
  }

  public async getOfflineBatchStatus(options: {
    provider: ProviderName;
    batchId: string;
    tenantId?: string;
  }): Promise<BatchJobRecord> {
    const adapter = this.offline.get(options.provider);
    if (!adapter) {
      throw new TerminalBusinessError(
        `No offline Batch API provider registered for '${options.provider}'.`,
        { errorCode: "UNREGISTERED_BATCH_PROVIDER" },
      );
    }
    const tenantId = options.tenantId ?? "tenant_default";
    this.assertTenantBatchAccess(tenantId, options.provider, options.batchId);
    this.ensureRemoteIdRehydrated(tenantId, options.provider, options.batchId, adapter);
    const adapterBatchId = this.scopedAdapterBatchId(tenantId, options.batchId);
    try {
      const rawRec = await adapter.getBatchStatus(adapterBatchId);
      const rec: BatchJobRecord = Object.freeze({
        ...rawRec,
        batch_id: options.batchId,
        metadata: {
          ...rawRec.metadata,
          tenant_id: tenantId,
        },
      });
      this.updateOfflineBatchRecord(tenantId, options.provider, rec);
      return rec;
    } catch (err) {
      if (isBatchNotFoundError(err) && this.db !== null) {
        const rawRec = this.loadOfflineBatchRow(
          "record_json",
          tenantId,
          options.provider,
          options.batchId,
        );
        if (rawRec !== null) {
          return JSON.parse(rawRec) as BatchJobRecord;
        }
      }
      throw err;
    }
  }

  public async getOfflineBatchResults(options: {
    provider: ProviderName;
    batchId: string;
    tenantId?: string;
  }): Promise<BatchItemResult[]> {
    const adapter = this.offline.get(options.provider);
    if (!adapter) {
      throw new TerminalBusinessError(
        `No offline Batch API provider registered for '${options.provider}'.`,
        { errorCode: "UNREGISTERED_BATCH_PROVIDER" },
      );
    }
    const tenantId = options.tenantId ?? "tenant_default";
    this.assertTenantBatchAccess(tenantId, options.provider, options.batchId);
    this.ensureRemoteIdRehydrated(tenantId, options.provider, options.batchId, adapter);
    const adapterBatchId = this.scopedAdapterBatchId(tenantId, options.batchId);
    try {
      const results = await adapter.getBatchResults(adapterBatchId);
      this.updateOfflineBatchResults(tenantId, options.provider, options.batchId, results);
      return results;
    } catch (err) {
      if (isBatchNotFoundError(err) && this.db !== null) {
        const rawRes = this.loadOfflineBatchRow(
          "results_json",
          tenantId,
          options.provider,
          options.batchId,
        );
        if (rawRes !== null) {
          const parsed = JSON.parse(rawRes) as BatchItemResult[];
          return parsed.map((item) => createBatchItemResult(item));
        }
      }
      throw err;
    }
  }

  public async cancelOfflineBatch(options: {
    provider: ProviderName;
    batchId: string;
    tenantId?: string;
  }): Promise<BatchJobRecord> {
    const adapter = this.offline.get(options.provider);
    if (!adapter) {
      throw new TerminalBusinessError(
        `No offline Batch API provider registered for '${options.provider}'.`,
        { errorCode: "UNREGISTERED_BATCH_PROVIDER" },
      );
    }
    const tenantId = options.tenantId ?? "tenant_default";
    this.assertTenantBatchAccess(tenantId, options.provider, options.batchId);
    this.ensureRemoteIdRehydrated(tenantId, options.provider, options.batchId, adapter);
    const adapterBatchId = this.scopedAdapterBatchId(tenantId, options.batchId);
    const rawRec = await adapter.cancelBatch(adapterBatchId);
    const rec: BatchJobRecord = Object.freeze({
      ...rawRec,
      batch_id: options.batchId,
      metadata: {
        ...rawRec.metadata,
        tenant_id: tenantId,
      },
    });
    if (this.db !== null) {
      this.updateOfflineBatchRecord(tenantId, options.provider, rec);
    }
    return rec;
  }
}
