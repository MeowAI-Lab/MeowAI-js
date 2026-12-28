/**
 * Engine 4: Dual-Track Batch Engine (Online Micro-Batch + 50% Batch API + TOON + WorkflowJournal + DLQ).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { CoreWorkflowJournal, Rational, canonicalizeJcs } from "@meowai/core";

import {
  BudgetExceededError,
  CircuitOpenError,
  MeowGateError,
  ModelRefusalError,
  PolicyDeniedError,
  TenantAccessDeniedError,
  TerminalBusinessError,
  TransientInfraError,
  UnpricedModelError,
} from "../../domain/errors.js";
import {
  type BatchItemRequest,
  type BatchItemResult,
  type BatchJobRecord,
  BatchJobStatus,
  type ProviderName,
  ServiceTier,
  createBatchItemRequest,
  createBatchItemResult,
} from "../../domain/models.js";
import { type RngPort, SystemRng, sha256Hex } from "../../domain/ports.js";
import type { ProviderBatchProtocol } from "../../domain/protocols.js";
import {
  DEFAULT_PRICE_CARDS,
  type DualBucketRateLimiter,
  type FiveWindowFractionBudget,
  type ModelPriceCard,
} from "../gateway/budget-and-resilience.js";
import type { BatchDualGuard } from "../ops/degradation-and-guard.js";
import { PROVIDER_BATCH_LIMITS } from "./http-providers.js";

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

function escapeToonCell(raw: string): string {
  if (raw.includes(",") || raw.includes('"') || raw.includes("\n") || raw.includes("\r")) {
    return `"${raw.replaceAll('"', '""')}"`;
  }
  return raw;
}

function parseCsvRows(body: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cur = "";
  let inQuotes = false;
  let i = 0;
  while (i < body.length) {
    const ch = body[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (body[i + 1] === '"') {
          cur += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i += 1;
        continue;
      }
      cur += ch;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
      i += 1;
      continue;
    }
    if (ch === ",") {
      row.push(cur);
      cur = "";
      i += 1;
      continue;
    }
    if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && body[i + 1] === "\n") i += 1;
      row.push(cur);
      if (row.length > 1 || row[0] !== "") {
        rows.push(row);
      }
      row = [];
      cur = "";
      i += 1;
      continue;
    }
    cur += ch;
    i += 1;
  }
  if (cur.length > 0 || row.length > 0) {
    row.push(cur);
    rows.push(row);
  }
  return rows;
}

export class ToonMicroBatchCodec {
  /**
   * TOON (Token-Oriented Object Notation) lossless compact tabular encoder + exact-once coverage auditor.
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
        escapeToonCell(it.item_id),
        ...options.fields.map((f) => escapeToonCell(String(it.payload[f] ?? ""))),
      ];
      rows.push(vals.join(","));
    }
    return rows.join("\n");
  }

  public static decodeRows(toonText: string): Array<Record<string, string>> {
    const firstNl = toonText.indexOf("\n");
    const headerLine = (firstNl >= 0 ? toonText.slice(0, firstNl) : toonText).trim();
    if (!headerLine) return [];
    const m = /^items\[\d+\]\{([^}]+)\}:$/.exec(headerLine);
    if (!m) {
      throw new TerminalBusinessError("Invalid TOON header format.", {
        errorCode: "INVALID_TOON_HEADER",
      });
    }
    const cols = m[1]!.split(",").map((c) => c.trim());
    const body = firstNl >= 0 ? toonText.slice(firstNl + 1) : "";
    const parsedRows = parseCsvRows(body);
    const out: Array<Record<string, string>> = [];
    for (const row of parsedRows) {
      if (row.length !== cols.length) {
        throw new TerminalBusinessError(
          `TOON row column mismatch: expected ${cols.length}, got ${row.length}.`,
          { errorCode: "INVALID_TOON_ROW" },
        );
      }
      const obj: Record<string, string> = {};
      for (let i = 0; i < cols.length; i += 1) {
        obj[cols[i]!] = row[i]!;
      }
      out.push(obj);
    }
    return out;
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
   * Zero-dependency crash-resumable batch journal + persistent `dead_letter.jsonl` DLQ.
   * Delegates JSONL append & torn-tail recovery to @meowai/core CoreWorkflowJournal.
   */
  public readonly journal_dir: string;
  public readonly run_id: string;
  public readonly journal_path: string;
  public readonly dlq_path: string;
  public readonly manifest_path: string;
  public readonly lock_path: string;
  private readonly coreJournal: CoreWorkflowJournal;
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
    this.coreJournal = new CoreWorkflowJournal(this.journal_dir, {
      filename: `${runId}.journal.jsonl`,
    });
    this.journal_path = this.coreJournal.journalPath;
    this.dlq_path = path.join(this.journal_dir, `${runId}.dead_letter.jsonl`);
    this.manifest_path = path.join(this.journal_dir, `${runId}.manifest.json`);
    this.lock_path = path.join(this.journal_dir, `${runId}.lock`);
  }

  public static semanticKey(options: {
    kind: string;
    itemId: string;
    payload: Record<string, unknown>;
    schemaVersion?: string;
    promptVersion?: string;
    model?: string;
  }): string {
    const body: Record<string, unknown> = {
      item_id: options.itemId,
      payload: options.payload,
      v: options.schemaVersion ?? "v1",
    };
    if (options.promptVersion) {
      body["prompt_version"] = options.promptVersion;
    }
    if (options.model) {
      body["model"] = options.model;
    }
    return CoreWorkflowJournal.semanticKey(options.kind, body);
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

  public [Symbol.dispose](): void {
    this.releaseExclusiveLock();
  }

  public reserveNewRunAtomic(metadata: Record<string, unknown>): void {
    const flags =
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      fs.constants.O_WRONLY |
      (fs.constants.O_NOFOLLOW ?? 0);
    const fd = fs.openSync(this.manifest_path, flags, 0o600);
    try {
      fs.writeFileSync(fd, canonicalizeJcs(metadata), "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }

  public writeManifestAtomic(metadata: Record<string, unknown>): void {
    const tmp = `${this.manifest_path}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    const flags =
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      fs.constants.O_WRONLY |
      (fs.constants.O_NOFOLLOW ?? 0);
    const fd = fs.openSync(tmp, flags, 0o600);
    try {
      fs.writeFileSync(fd, canonicalizeJcs(metadata), "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, this.manifest_path);
  }

  public loadCompleted(): Map<string, BatchItemResult> {
    if (!fs.existsSync(this.journal_path)) {
      return new Map();
    }
    const done = new Map<string, BatchItemResult>();
    const rawEntries = this.coreJournal.loadAll();
    for (const [skey, payload] of rawEntries.entries()) {
      const candidate =
        payload["result"] && typeof payload["result"] === "object"
          ? (payload["result"] as BatchItemResult)
          : (payload as unknown as BatchItemResult);
      if (!candidate || typeof candidate !== "object" || typeof candidate.item_id !== "string") {
        continue;
      }
      done.set(
        skey,
        createBatchItemResult({
          item_id: candidate.item_id,
          ok: Boolean(candidate.ok),
          from_journal: true,
          data: candidate.data,
          error_code: candidate.error_code,
          error_message: candidate.error_message,
          dlq: candidate.dlq,
        }),
      );
    }
    return done;
  }

  public appendResult(semanticKey: string, result: BatchItemResult): void {
    this.coreJournal.append(semanticKey, { result });
  }

  public appendDlq(
    semanticKey: string,
    result: BatchItemResult,
    item?: BatchItemRequest | null,
  ): void {
    const row: Record<string, unknown> = {
      semantic_key: semanticKey,
      result,
    };
    if (item !== undefined && item !== null) {
      row["item"] = item;
    }
    const fd = fs.openSync(this.dlq_path, "a", 0o600);
    try {
      fs.writeFileSync(fd, `${JSON.stringify(row)}\n`, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }

  public loadDlqEntries(): Map<string, readonly [BatchItemResult, BatchItemRequest | null]> {
    if (!fs.existsSync(this.dlq_path)) {
      return new Map();
    }
    const lines = fs.readFileSync(this.dlq_path, "utf8").split(/\r?\n/);
    if (lines.length > 0 && lines[lines.length - 1] === "") {
      lines.pop();
    }
    const entries = new Map<string, readonly [BatchItemResult, BatchItemRequest | null]>();
    for (let idx = 0; idx < lines.length; idx += 1) {
      const text = lines[idx]!.trim();
      if (!text) continue;
      try {
        const row = JSON.parse(text) as Record<string, unknown>;
        const skey = String(row["semantic_key"] ?? "");
        const resRaw = row["result"] as BatchItemResult | undefined;
        if (!skey || !resRaw || typeof resRaw !== "object") continue;
        const res = createBatchItemResult(resRaw);
        const itemRaw = row["item"] as BatchItemRequest | undefined;
        const req =
          itemRaw && typeof itemRaw === "object" ? createBatchItemRequest(itemRaw) : null;
        entries.set(skey, [res, req] as const);
      } catch {
        if (idx === lines.length - 1) break;
      }
    }
    return entries;
  }

  public loadDlq(): Map<string, BatchItemResult> {
    const out = new Map<string, BatchItemResult>();
    for (const [k, [res]] of this.loadDlqEntries().entries()) {
      out.set(k, res);
    }
    return out;
  }

  public rewriteDlqAtomic(
    entries: ReadonlyArray<readonly [string, BatchItemResult, BatchItemRequest | null]>,
  ): void {
    if (entries.length === 0) {
      if (fs.existsSync(this.dlq_path)) {
        fs.unlinkSync(this.dlq_path);
      }
      return;
    }
    const tmp = `${this.dlq_path}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
    const flags =
      fs.constants.O_CREAT |
      fs.constants.O_EXCL |
      fs.constants.O_WRONLY |
      (fs.constants.O_NOFOLLOW ?? 0);
    const fd = fs.openSync(tmp, flags, 0o600);
    try {
      for (const [skey, res, item] of entries) {
        const row: Record<string, unknown> = { semantic_key: skey, result: res };
        if (item !== null) row["item"] = item;
        fs.writeFileSync(fd, `${JSON.stringify(row)}\n`, "utf8");
      }
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, this.dlq_path);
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
    const n = options.items.length;
    if (n === 0) return [...this.committed_order];

    const ready = new Map<number, readonly [string, Record<string, unknown>]>();
    let nextQueueIdx = 0;
    let firstErr: unknown = null;
    let notifyCommitter: (() => void) | null = null;

    const wake = (): void => {
      if (notifyCommitter !== null) {
        const fn = notifyCommitter;
        notifyCommitter = null;
        fn();
      }
    };

    const workerCount = Math.min(Math.max(1, options.maxConcurrency ?? 8), n);
    const worker = async (): Promise<void> => {
      for (;;) {
        if (firstErr !== null) return;
        const idx = nextQueueIdx;
        if (idx >= n) return;
        nextQueueIdx += 1;
        const it = options.items[idx]!;
        try {
          const artifact = await options.prepareFn(it);
          ready.set(idx, [it.item_id, artifact] as const);
          wake();
        } catch (err) {
          if (firstErr === null) firstErr = err;
          wake();
          return;
        }
      }
    };

    const committer = async (): Promise<void> => {
      let nextCommit = 0;
      while (nextCommit < n) {
        if (firstErr !== null) return;
        const pair = ready.get(nextCommit);
        if (pair !== undefined) {
          ready.delete(nextCommit);
          try {
            await options.commitFn(pair[0], pair[1]);
          } catch (err) {
            if (firstErr === null) firstErr = err;
            wake();
            return;
          }
          this.committed_order.push(pair[0]);
          nextCommit += 1;
          continue;
        }
        if (firstErr !== null) return;
        await new Promise<void>((resolve) => {
          notifyCommitter = resolve;
        });
      }
    };

    await Promise.allSettled([
      ...Array.from({ length: workerCount }, () => worker()),
      committer(),
    ]);
    if (firstErr !== null) throw firstErr;
    return [...this.committed_order];
  }
}

export interface BatchCostRecommendation {
  readonly recommended_track: string;
  readonly online_cached_usd: Rational;
  readonly offline_batch_usd: Rational;
  readonly reason: string;
  readonly flex_usd?: Rational;
  readonly scale_tier_hint?: string;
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
    cacheWritePer1mUsd?: Rational | null;
    batchCacheHitRatio?: number;
    flexFallbackRate?: number;
    allowFlex?: boolean;
    slaHours?: number;
  }): BatchCostRecommendation {
    const n = Math.max(1, options.itemCount);
    const slaHours = options.slaHours ?? 24.0;
    const writeRate = options.cacheWritePer1mUsd ?? options.inputPer1mUsd;
    const scaleHint = n <= 100 ? "small_office_tabular_hint" : "production_batch_engine";

    const onlinePrefix = Rational.of(options.sharedPrefixTokens, 1_000_000).mul(
      writeRate.add(Rational.of(n - 1).mul(options.cacheReadPer1mUsd)),
    );
    const onlineDyn = Rational.of(n * options.perItemDynamicTokens, 1_000_000).mul(
      options.inputPer1mUsd,
    );
    const onlineOut = Rational.of(n * options.perItemOutputTokens, 1_000_000).mul(
      options.outputPer1mUsd,
    );
    const onlineTotal = onlinePrefix.add(onlineDyn).add(onlineOut);

    const clampedBatchHit = Rational.of(
      Math.round(Math.max(0.0, Math.min(1.0, options.batchCacheHitRatio ?? 0.0)) * 1000),
      1000,
    );
    const batchPrefixPerReq = Rational.ONE.sub(clampedBatchHit)
      .mul(options.inputPer1mUsd)
      .add(clampedBatchHit.mul(options.cacheReadPer1mUsd));
    const batchPrefix = Rational.of(n * options.sharedPrefixTokens, 1_000_000).mul(
      batchPrefixPerReq,
    );
    const batchDyn = Rational.of(n * options.perItemDynamicTokens, 1_000_000).mul(
      options.inputPer1mUsd,
    );
    const batchOut = Rational.of(n * options.perItemOutputTokens, 1_000_000).mul(
      options.outputPer1mUsd,
    );
    const offlineTotal = batchPrefix.add(batchDyn).add(batchOut).mul(Rational.of(1, 2));

    const fbFrac = Rational.of(
      Math.round(Math.max(0.0, Math.min(1.0, options.flexFallbackRate ?? 0.05)) * 1000),
      1000,
    );
    const flexMultiplier = Rational.ONE.sub(fbFrac).mul(Rational.of(1, 2)).add(fbFrac);
    const flexTotal = onlineTotal.mul(flexMultiplier);

    if (slaHours < 4.0) {
      if (options.allowFlex && flexTotal.lt(onlineTotal)) {
        return Object.freeze({
          recommended_track: "flex_50pct",
          online_cached_usd: onlineTotal,
          offline_batch_usd: offlineTotal,
          flex_usd: flexTotal,
          scale_tier_hint: scaleHint,
          reason: `SLA (${slaHours}h) tighter than 24h Batch SLA; Flex 50% with Standard fallback preserves cache locality and saves ~45-50%.`,
        });
      }
      return Object.freeze({
        recommended_track: "online_cached_micro_batch",
        online_cached_usd: onlineTotal,
        offline_batch_usd: offlineTotal,
        flex_usd: flexTotal,
        scale_tier_hint: scaleHint,
        reason: `SLA (${slaHours}h) tighter than 24h Batch SLA; use online cached micro-batch.`,
      });
    }
    if (options.allowFlex && flexTotal.lte(onlineTotal) && flexTotal.lt(offlineTotal)) {
      return Object.freeze({
        recommended_track: "flex_50pct",
        online_cached_usd: onlineTotal,
        offline_batch_usd: offlineTotal,
        flex_usd: flexTotal,
        scale_tier_hint: scaleHint,
        reason:
          "Flex 50% + Prompt Cache locality beats both Standard cached and uncached 24h Batch API.",
      });
    }
    if (onlineTotal.lt(offlineTotal)) {
      return Object.freeze({
        recommended_track: "online_cached_micro_batch",
        online_cached_usd: onlineTotal,
        offline_batch_usd: offlineTotal,
        flex_usd: flexTotal,
        scale_tier_hint: scaleHint,
        reason:
          "Large shared prefix hits 0.1x Prompt Cache, beating 0.5x Batch API without cache locality!",
      });
    }
    return Object.freeze({
      recommended_track: "offline_batch_50pct",
      online_cached_usd: onlineTotal,
      offline_batch_usd: offlineTotal,
      flex_usd: flexTotal,
      scale_tier_hint: scaleHint,
      reason: "Dynamic/output tokens dominate; 50%-discount Offline Batch API wins on unit cost.",
    });
  }

  public static recommendForModel(options: {
    modelId: string;
    itemCount: number;
    sharedPrefixTokens: number;
    perItemDynamicTokens: number;
    perItemOutputTokens: number;
    priceCards?: Readonly<Record<string, ModelPriceCard>> | null;
    batchCacheHitRatio?: number;
    flexFallbackRate?: number;
    allowFlex?: boolean;
    slaHours?: number;
  }): BatchCostRecommendation {
    const cards = options.priceCards ?? DEFAULT_PRICE_CARDS;
    const card = cards[options.modelId];
    if (!card) {
      throw new UnpricedModelError(options.modelId);
    }
    return BatchVsCachedCostAdvisor.recommend({
      itemCount: options.itemCount,
      sharedPrefixTokens: options.sharedPrefixTokens,
      perItemDynamicTokens: options.perItemDynamicTokens,
      perItemOutputTokens: options.perItemOutputTokens,
      inputPer1mUsd: card.input_per_1m_usd,
      cacheReadPer1mUsd: card.cache_read_per_1m_usd,
      cacheWritePer1mUsd: card.cache_write_per_1m_usd,
      outputPer1mUsd: card.output_per_1m_usd,
      batchCacheHitRatio: options.batchCacheHitRatio,
      flexFallbackRate: options.flexFallbackRate,
      allowFlex: options.allowFlex,
      slaHours: options.slaHours,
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
  readonly dlq_path?: string | null;
  readonly skipped_dlq_from_journal?: number;
  readonly paused_budget_exhausted?: boolean;
  readonly remaining_unprocessed?: number;
  readonly pause_reason?: string | null;
  readonly dry_run_preview?: boolean;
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

  private readonly pendingOfflineReservations = new Map<
    string,
    {
      budget: FiveWindowFractionBudget;
      resId: string;
      estInTotal: number;
      estOutTotal: number;
    }
  >();

  private resolveJournalRoot(tenantId?: string): string {
    const trimmed = tenantId?.trim();
    if (!trimmed) {
      return this.journalRoot;
    }
    return path.join(this.journalRoot, "tenants", sha256Hex(trimmed).slice(0, 24));
  }

  private settlePendingOfflineReservation(
    tenantId: string,
    provider: ProviderName,
    batchId: string,
    mode: "completed" | "cancelled",
  ): void {
    const key = `${tenantId}\0${provider}\0${batchId}`;
    const entry = this.pendingOfflineReservations.get(key);
    if (!entry) {
      return;
    }
    this.pendingOfflineReservations.delete(key);
    if (mode === "cancelled") {
      entry.budget.settle(entry.resId, {
        usage: {
          input_uncached_tokens: 0,
          cache_read_tokens: 0,
          cache_write_tokens: 0,
          output_tokens: 0,
          reasoning_tokens: 0,
          discarded_retry_input_tokens: 0,
          discarded_retry_output_tokens: 0,
          full_input_tokens: 0,
          cache_hit_ratio: 0,
        },
        completed: true,
      });
      return;
    }
    entry.budget.settle(entry.resId, {
      usage: {
        input_uncached_tokens: entry.estInTotal,
        cache_read_tokens: 0,
        cache_write_tokens: 0,
        output_tokens: entry.estOutTotal,
        reasoning_tokens: 0,
        discarded_retry_input_tokens: 0,
        discarded_retry_output_tokens: 0,
        full_input_tokens: entry.estInTotal,
        cache_hit_ratio: 0,
      },
      completed: true,
    });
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
    promptVersion?: string;
    model?: string;
    maxItemRetries?: number;
    baseRetryBackoffSeconds?: number;
    skipDlqOnResume?: boolean;
    failFastOnError?: boolean;
    rateLimiter?: DualBucketRateLimiter | null;
    estimatedTokensPerItem?: number;
    rateLimitWaitSeconds?: number;
    rng?: RngPort | null;
    budget?: FiveWindowFractionBudget | null;
    budgetModelId?: string;
    estimatedInputTokensPerItem?: number;
    estimatedMaxOutputTokensPerItem?: number;
    budgetTier?: ServiceTier;
    tenantId?: string;
    requirePreflightApproval?: boolean;
    autoApproveThresholdUsd?: Rational | null;
    pauseOnBudgetExceeded?: boolean;
    dualGuard?: BatchDualGuard | null;
    dryRun?: boolean | null;
    approvalToken?: string | null;
  }): Promise<OnlineBatchReport> {
    if (options.dualGuard) {
      const verdict = options.dualGuard.authorizeExecution({
        itemCount: options.items.length,
        dryRun: options.dryRun ?? null,
        approvalToken: options.approvalToken ?? null,
      });
      if (!verdict.allow_side_effects) {
        return Object.freeze({
          run_id: options.runId,
          total_items: options.items.length,
          succeeded: 0,
          failed: 0,
          resumed_from_journal: 0,
          results: Object.freeze([]),
          dlq_items: Object.freeze([]),
          dlq_path: null,
          remaining_unprocessed: options.items.length,
          pause_reason: verdict.reason,
          dry_run_preview: true,
        });
      }
    }
    const schemaVersion = options.schemaVersion ?? "v1";
    const promptVersion = options.promptVersion ?? "";
    const model = options.model ?? "";
    const maxItemRetries = options.maxItemRetries ?? 1;
    const baseBackoff = options.baseRetryBackoffSeconds ?? 0.0;
    const skipDlqOnResume = options.skipDlqOnResume ?? false;
    const failFastOnError = options.failFastOnError ?? false;
    const rateLimiter = options.rateLimiter ?? null;
    const estTokens = options.estimatedTokensPerItem ?? 256;
    const rlWaitSec = options.rateLimitWaitSeconds ?? 5.0;
    const effRng = options.rng ?? new SystemRng();
    const pauseOnBudgetExceeded = options.pauseOnBudgetExceeded ?? true;

    const journal = new WorkflowJournal(this.resolveJournalRoot(options.tenantId), options.runId);
    journal.acquireExclusiveLock();
    try {
      const completed = journal.loadCompleted();
      const priorDlq = skipDlqOnResume ? journal.loadDlq() : new Map<string, BatchItemResult>();

      const queue: Array<readonly [number, BatchItemRequest]> = [];
      const resultsByIdx = new Map<number, BatchItemResult>();
      const dlq: BatchItemResult[] = [];
      let resumedCount = 0;
      let skippedDlqCount = 0;

      for (let origIdx = 0; origIdx < options.items.length; origIdx += 1) {
        const item = options.items[origIdx]!;
        const skey = WorkflowJournal.semanticKey({
          kind: "online_batch",
          itemId: item.item_id,
          payload: item.payload,
          schemaVersion,
          promptVersion,
          model,
        });
        const existing = completed.get(skey);
        if (existing !== undefined) {
          resultsByIdx.set(origIdx, existing);
          resumedCount += 1;
        } else if (skipDlqOnResume && priorDlq.has(skey)) {
          const prev = priorDlq.get(skey)!;
          resultsByIdx.set(origIdx, prev);
          dlq.push(prev);
          skippedDlqCount += 1;
        } else {
          queue.push([origIdx, item] as const);
        }
      }

      if (
        options.budget &&
        options.budgetModelId &&
        options.requirePreflightApproval &&
        queue.length > 0
      ) {
        const pf = options.budget.preflightBatch({
          modelId: options.budgetModelId,
          itemCount: queue.length,
          estimatedInputTokensPerItem: options.estimatedInputTokensPerItem ?? 256,
          estimatedMaxOutputTokensPerItem: options.estimatedMaxOutputTokensPerItem ?? 128,
          tier: options.budgetTier ?? ServiceTier.STANDARD,
          tenantId: options.tenantId ?? "default",
          batchId: options.runId,
          autoApproveThresholdUsd: options.autoApproveThresholdUsd ?? null,
        });
        if (pf.decision !== "approved") {
          throw new BudgetExceededError(pf.reason, {
            window: pf.blocking_window ?? "preflight",
          });
        }
      }

      // Priority queue order (P0 -> P1 -> P2, tie-break by original index)
      queue.sort((a, b) => a[1].priority - b[1].priority || a[0] - b[0]);
      let cursor = 0;
      let budgetPaused = false;
      let pauseReason: string | null = null;

      const worker = async (): Promise<void> => {
        for (;;) {
          if (budgetPaused || cursor >= queue.length) return;
          const [origIdx, item] = queue[cursor]!;
          cursor += 1;
          const skey = WorkflowJournal.semanticKey({
            kind: "online_batch",
            itemId: item.item_id,
            payload: item.payload,
            schemaVersion,
            promptVersion,
            model,
          });

          let attempts = 0;
          for (;;) {
            let reservedTok = 0;
            let acquiredRl = false;
            try {
              if (rateLimiter !== null) {
                reservedTok = await rateLimiter.acquire({
                  estimatedTokens: estTokens,
                  waitTimeoutSeconds: rlWaitSec,
                });
                acquiredRl = true;
              }
              const data = await options.workerFn(item);
              const res = createBatchItemResult({ item_id: item.item_id, ok: true, data });
              journal.appendResult(skey, res);
              resultsByIdx.set(origIdx, res);
              break;
            } catch (err) {
              if (err instanceof BudgetExceededError) {
                if (pauseOnBudgetExceeded) {
                  budgetPaused = true;
                  pauseReason ??= err.message;
                  return;
                }
                const res = createBatchItemResult({
                  item_id: item.item_id,
                  ok: false,
                  error_code: err.error_code,
                  error_message: err.message,
                  dlq: true,
                });
                journal.appendDlq(skey, res, item);
                resultsByIdx.set(origIdx, res);
                dlq.push(res);
                break;
              }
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
                journal.appendDlq(skey, res, item);
                resultsByIdx.set(origIdx, res);
                dlq.push(res);
                break;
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
                journal.appendDlq(skey, res, item);
                resultsByIdx.set(origIdx, res);
                dlq.push(res);
                break;
              }
              const retryAfter =
                err instanceof TransientInfraError && err.retry_after_seconds !== null
                  ? err.retry_after_seconds
                  : null;
              const delaySec =
                retryAfter !== null
                  ? Math.min(retryAfter, 32.0)
                  : Math.min(baseBackoff * 2 ** (attempts - 1), 32.0) * effRng.random();
              if (delaySec > 0.0) {
                await new Promise<void>((resolve) => setTimeout(resolve, delaySec * 1000));
              }
            } finally {
              if (acquiredRl && rateLimiter !== null) {
                rateLimiter.releaseAndReconcile({
                  reservedTokens: reservedTok,
                  actualTokens: reservedTok,
                });
              }
            }
          }
        }
      };

      const workerCount = Math.min(this.max_concurrency, queue.length);
      if (workerCount > 0) {
        await Promise.allSettled(Array.from({ length: workerCount }, () => worker()));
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
      const remainingUnprocessed = Math.max(0, options.items.length - resultsByIdx.size);
      const dlqFile = fs.existsSync(journal.dlq_path) ? journal.dlq_path : null;
      journal.writeManifestAtomic({
        run_id: options.runId,
        status: budgetPaused ? "paused_budget_exhausted" : "completed",
        total: options.items.length,
        succeeded,
        failed,
        resumed: resumedCount,
        skipped_dlq: skippedDlqCount,
        remaining_unprocessed: remainingUnprocessed,
        pause_reason: pauseReason,
        dlq_path: dlqFile,
      });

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
        dlq_path: dlqFile,
        skipped_dlq_from_journal: skippedDlqCount,
        paused_budget_exhausted: budgetPaused,
        remaining_unprocessed: remainingUnprocessed,
        pause_reason: pauseReason,
      });
    } finally {
      journal.releaseExclusiveLock();
    }
  }

  public async replayDlq(options: {
    runId: string;
    workerFn: (item: BatchItemRequest) => Promise<Record<string, unknown>>;
    maxItemRetries?: number;
    baseRetryBackoffSeconds?: number;
    tenantId?: string;
  }): Promise<OnlineBatchReport> {
    const maxItemRetries = options.maxItemRetries ?? 1;
    const baseBackoff = options.baseRetryBackoffSeconds ?? 0.0;
    const journal = new WorkflowJournal(this.resolveJournalRoot(options.tenantId), options.runId);
    journal.acquireExclusiveLock();
    try {
      const dlqMap = journal.loadDlqEntries();
      if (dlqMap.size === 0) {
        return Object.freeze({
          run_id: options.runId,
          total_items: 0,
          succeeded: 0,
          failed: 0,
          resumed_from_journal: 0,
          results: Object.freeze([]),
          dlq_items: Object.freeze([]),
          dlq_path: null,
        });
      }
      const completed = journal.loadCompleted();
      const orderedResults: BatchItemResult[] = [];
      const remainingDlq: Array<readonly [string, BatchItemResult, BatchItemRequest | null]> = [];
      let resumed = 0;

      for (const [skey, [prevRes, itemReq]] of dlqMap.entries()) {
        const done = completed.get(skey);
        if (done !== undefined) {
          orderedResults.push(done);
          resumed += 1;
          continue;
        }
        if (itemReq === null) {
          orderedResults.push(prevRes);
          remainingDlq.push([skey, prevRes, null] as const);
          continue;
        }
        let attempts = 0;
        let finalRes: BatchItemResult | null = null;
        for (;;) {
          try {
            const data = await options.workerFn(itemReq);
            finalRes = createBatchItemResult({ item_id: itemReq.item_id, ok: true, data });
            journal.appendResult(skey, finalRes);
            break;
          } catch (err) {
            if (
              err instanceof TerminalBusinessError ||
              err instanceof PolicyDeniedError ||
              err instanceof ModelRefusalError
            ) {
              finalRes = createBatchItemResult({
                item_id: itemReq.item_id,
                ok: false,
                error_code: err.error_code,
                error_message: err.message,
                dlq: true,
              });
              break;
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
              finalRes = createBatchItemResult({
                item_id: itemReq.item_id,
                ok: false,
                error_code: code,
                error_message: msg,
                dlq: true,
              });
              break;
            }
            if (baseBackoff > 0.0) {
              await new Promise<void>((resolve) =>
                setTimeout(resolve, Math.min(baseBackoff * 2 ** (attempts - 1), 32.0) * 1000),
              );
            }
          }
        }
        orderedResults.push(finalRes!);
        if (!finalRes!.ok) {
          remainingDlq.push([skey, finalRes!, itemReq] as const);
        }
      }

      journal.rewriteDlqAtomic(remainingDlq);
      const succeeded = orderedResults.filter((r) => r.ok).length;
      const failed = orderedResults.filter((r) => !r.ok).length;
      const dlqFile = fs.existsSync(journal.dlq_path) ? journal.dlq_path : null;
      return Object.freeze({
        run_id: options.runId,
        total_items: orderedResults.length,
        succeeded,
        failed,
        resumed_from_journal: resumed,
        results: Object.freeze(orderedResults),
        dlq_items: Object.freeze(remainingDlq.map(([, r]) => r)),
        dlq_path: dlqFile,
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
    maxTransientRetries?: number;
    baseRetryBackoffSeconds?: number;
  }): Promise<BatchItemResult[]> {
    if (options.items.length === 0) {
      return [];
    }
    const maxTransientRetries = options.maxTransientRetries ?? 1;
    const baseBackoff = options.baseRetryBackoffSeconds ?? 0.0;
    const toonText = ToonMicroBatchCodec.encode(options.items, { fields: options.fields });
    const expectedIds = options.items.map((it) => it.item_id);

    let attempts = 0;
    for (;;) {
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
        if (
          err instanceof BudgetExceededError ||
          err instanceof PolicyDeniedError ||
          err instanceof UnpricedModelError ||
          err instanceof CircuitOpenError
        ) {
          throw err;
        }
        if (err instanceof TransientInfraError) {
          attempts += 1;
          if (attempts <= maxTransientRetries) {
            if (baseBackoff > 0.0) {
              await new Promise<void>((resolve) =>
                setTimeout(resolve, Math.min(baseBackoff * 2 ** (attempts - 1), 16.0) * 1000),
              );
            }
            continue;
          }
        }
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
          maxTransientRetries,
          baseRetryBackoffSeconds: baseBackoff,
        });
        const right = await this.runToonMicroBatchWithBinarySplit({
          items: options.items.slice(mid),
          fields: options.fields,
          batchCallFn: options.batchCallFn,
          maxTransientRetries,
          baseRetryBackoffSeconds: baseBackoff,
        });
        return [...left, ...right];
      }
    }
  }

  public async runChunkedMicroBatch(options: {
    runId: string;
    items: readonly BatchItemRequest[];
    fields: readonly string[];
    batchCallFn: (
      toonText: string,
      items: readonly BatchItemRequest[],
    ) => Promise<Array<Record<string, unknown>>>;
    chunkSize?: number;
    schemaVersion?: string;
    promptVersion?: string;
    model?: string;
    tenantId?: string;
    maxTransientRetries?: number;
    baseRetryBackoffSeconds?: number;
  }): Promise<OnlineBatchReport> {
    const effChunk = Math.max(1, Math.min(Math.trunc(options.chunkSize ?? 10), 50));
    const schemaVersion = options.schemaVersion ?? "v1";
    const promptVersion = options.promptVersion ?? "";
    const model = options.model ?? "";
    const journal = new WorkflowJournal(this.resolveJournalRoot(options.tenantId), options.runId);
    journal.acquireExclusiveLock();
    try {
      const completed = journal.loadCompleted();
      const resultsByIdx = new Map<number, BatchItemResult>();
      const pendingPairs: Array<readonly [number, string, BatchItemRequest]> = [];
      let resumedCount = 0;

      for (let idx = 0; idx < options.items.length; idx += 1) {
        const item = options.items[idx]!;
        const skey = WorkflowJournal.semanticKey({
          kind: "micro_batch",
          itemId: item.item_id,
          payload: item.payload,
          schemaVersion,
          promptVersion,
          model,
        });
        const done = completed.get(skey);
        if (done !== undefined) {
          resultsByIdx.set(idx, done);
          resumedCount += 1;
        } else {
          pendingPairs.push([idx, skey, item] as const);
        }
      }

      const chunks: Array<Array<readonly [number, string, BatchItemRequest]>> = [];
      for (let i = 0; i < pendingPairs.length; i += effChunk) {
        chunks.push(pendingPairs.slice(i, i + effChunk));
      }

      const sem = new AsyncSemaphore(this.max_concurrency);
      const dlq: BatchItemResult[] = [];
      let fatalError: unknown = null;

      const settled = await Promise.allSettled(
        chunks.map(async (chunk) => {
          if (fatalError !== null) {
            return;
          }
          await sem.acquire();
          try {
            if (fatalError !== null) {
              return;
            }
            const subItems = chunk.map(([, , it]) => it);
            const chunkRes = await this.runToonMicroBatchWithBinarySplit({
              items: subItems,
              fields: options.fields,
              batchCallFn: options.batchCallFn,
              maxTransientRetries: options.maxTransientRetries,
              baseRetryBackoffSeconds: options.baseRetryBackoffSeconds,
            });
            for (let i = 0; i < chunk.length; i += 1) {
              const [origIdx, skey, origItem] = chunk[i]!;
              const res = chunkRes[i]!;
              if (res.ok) {
                journal.appendResult(skey, res);
              } else {
                journal.appendDlq(skey, res, origItem);
                dlq.push(res);
              }
              resultsByIdx.set(origIdx, res);
            }
          } catch (err) {
            if (fatalError === null) {
              fatalError = err;
            }
            throw err;
          } finally {
            sem.release();
          }
        }),
      );

      if (fatalError !== null) {
        throw fatalError;
      }
      for (const s of settled) {
        if (s.status === "rejected") {
          throw s.reason;
        }
      }

      const ordered: BatchItemResult[] = [];
      for (let i = 0; i < options.items.length; i += 1) {
        const r = resultsByIdx.get(i);
        if (r !== undefined) ordered.push(r);
      }
      const succeeded = ordered.filter((r) => r.ok).length;
      const failed = ordered.filter((r) => !r.ok).length;
      const dlqFile = fs.existsSync(journal.dlq_path) ? journal.dlq_path : null;
      journal.writeManifestAtomic({
        run_id: options.runId,
        mode: "chunked_micro_batch",
        chunk_size: effChunk,
        total: options.items.length,
        succeeded,
        failed,
        resumed: resumedCount,
        dlq_path: dlqFile,
      });
      return Object.freeze({
        run_id: options.runId,
        total_items: options.items.length,
        succeeded,
        failed,
        resumed_from_journal: resumedCount,
        results: Object.freeze(ordered),
        dlq_items: Object.freeze(dlq),
        dlq_path: dlqFile,
      });
    } finally {
      journal.releaseExclusiveLock();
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
    budget?: FiveWindowFractionBudget | null;
    estimatedInputTokensPerItem?: number;
    estimatedOutputTokensPerItem?: number;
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

    let resId: string | null = null;
    const estInTotal =
      options.items.length * Math.max(1, options.estimatedInputTokensPerItem ?? 500);
    const estOutTotal =
      options.items.length * Math.max(1, options.estimatedOutputTokensPerItem ?? 256);
    if (options.budget && options.items.length > 0) {
      resId = options.budget.reserve({
        modelId: options.model,
        inputTokens: estInTotal,
        maxOutputTokens: estOutTotal,
        tier: ServiceTier.BATCH,
        tenantId,
        runId: options.batchId,
        batchId: options.batchId,
      });
    }

    let rawRec: BatchJobRecord;
    try {
      rawRec = await adapter.startBatch({
        batchId: adapterBatchId,
        model: options.model,
        items: options.items,
        systemPrompt: options.systemPrompt,
        jsonSchema: options.jsonSchema ?? null,
      });
    } catch (err) {
      if (resId !== null && options.budget) {
        const isUnbilledClientReject =
          (err instanceof TerminalBusinessError &&
            err.status_code !== null &&
            err.status_code >= 400 &&
            err.status_code < 500 &&
            err.status_code !== 408) ||
          err instanceof PolicyDeniedError ||
          (err instanceof TransientInfraError &&
            (err.status_code === 429 || err.error_code === "RATE_LIMIT_LOCAL"));
        options.budget.settle(resId, {
          usage: {
            input_uncached_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            output_tokens: 0,
            reasoning_tokens: 0,
            discarded_retry_input_tokens: 0,
            discarded_retry_output_tokens: 0,
            full_input_tokens: 0,
            cache_hit_ratio: 0,
          },
          completed: isUnbilledClientReject,
        });
      }
      throw err;
    }

    const rec: BatchJobRecord = Object.freeze({
      ...rawRec,
      batch_id: options.batchId,
      metadata: {
        ...rawRec.metadata,
        tenant_id: tenantId,
      },
    });
    this.recordOfflineOwner(options.provider, options.batchId, tenantId);

    // Persist remote_batch_id immediately before attempting result retrieval so a network error
    // during getBatchResults can never lose the paid remote batch handle.
    if (this.db !== null) {
      this.saveOfflineBatch(tenantId, options.provider, rec, []);
    }

    if (resId !== null && options.budget) {
      const resKey = `${tenantId}\0${options.provider}\0${options.batchId}`;
      this.pendingOfflineReservations.set(resKey, {
        budget: options.budget,
        resId,
        estInTotal,
        estOutTotal,
      });
    }

    if (
      rec.status === BatchJobStatus.COMPLETED ||
      rec.status === BatchJobStatus.PARTIAL_FAILURE
    ) {
      this.settlePendingOfflineReservation(tenantId, options.provider, options.batchId, "completed");
      if (this.db !== null) {
        let resItems: BatchItemResult[] = [];
        try {
          resItems = await adapter.getBatchResults(adapterBatchId);
          this.saveOfflineBatch(tenantId, options.provider, rec, resItems);
        } catch (err) {
          if (!isBatchNotFoundError(err)) {
            throw err;
          }
        }
      }
    } else if (rec.status === BatchJobStatus.CANCELLED || rec.status === BatchJobStatus.FAILED) {
      this.settlePendingOfflineReservation(
        tenantId,
        options.provider,
        options.batchId,
        rec.status === BatchJobStatus.CANCELLED ? "cancelled" : "completed",
      );
    }
    return rec;
  }

  public async submitOfflineBatchChunked(options: {
    provider: ProviderName;
    batchId: string;
    model: string;
    items: readonly BatchItemRequest[];
    systemPrompt: string;
    jsonSchema?: Record<string, unknown> | null;
    tenantId?: string;
    maxItemsPerChunk?: number | null;
    maxBytesPerChunk?: number | null;
    budget?: FiveWindowFractionBudget | null;
  }): Promise<BatchJobRecord[]> {
    if (options.items.length === 0) return [];
    const limits = PROVIDER_BATCH_LIMITS[options.provider] ?? ([50_000, 200 * 1024 * 1024] as const);
    const itemLimit = Math.max(1, Math.min(options.maxItemsPerChunk ?? limits[0], limits[0]));
    const byteLimit = Math.max(1024, Math.min(options.maxBytesPerChunk ?? limits[1], limits[1]));

    const shards: BatchItemRequest[][] = [];
    let curShard: BatchItemRequest[] = [];
    let curBytes = 0;
    const sysBytes = Buffer.byteLength(options.systemPrompt, "utf8");

    for (const it of options.items) {
      const itemBytes = Buffer.byteLength(JSON.stringify(it.payload), "utf8") + sysBytes + 256;
      if (curShard.length > 0 && (curShard.length >= itemLimit || curBytes + itemBytes > byteLimit)) {
        shards.push(curShard);
        curShard = [];
        curBytes = 0;
      }
      curShard.push(it);
      curBytes += itemBytes;
    }
    if (curShard.length > 0) shards.push(curShard);

    const records: BatchJobRecord[] = [];
    for (let idx = 0; idx < shards.length; idx += 1) {
      const subId =
        shards.length === 1
          ? options.batchId
          : `${options.batchId}_p${String(idx + 1).padStart(3, "0")}`;
      const rec = await this.submitOfflineBatch({
        provider: options.provider,
        batchId: subId,
        model: options.model,
        items: shards[idx]!,
        systemPrompt: options.systemPrompt,
        jsonSchema: options.jsonSchema ?? null,
        tenantId: options.tenantId,
        budget: options.budget,
      });
      records.push(rec);
    }
    return records;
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
      if (
        rec.status === BatchJobStatus.COMPLETED ||
        rec.status === BatchJobStatus.PARTIAL_FAILURE ||
        rec.status === BatchJobStatus.FAILED
      ) {
        this.settlePendingOfflineReservation(
          tenantId,
          options.provider,
          options.batchId,
          "completed",
        );
      } else if (rec.status === BatchJobStatus.CANCELLED) {
        this.settlePendingOfflineReservation(
          tenantId,
          options.provider,
          options.batchId,
          "cancelled",
        );
      }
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
      this.settlePendingOfflineReservation(tenantId, options.provider, options.batchId, "completed");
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
    this.settlePendingOfflineReservation(tenantId, options.provider, options.batchId, "cancelled");
    return rec;
  }
}
