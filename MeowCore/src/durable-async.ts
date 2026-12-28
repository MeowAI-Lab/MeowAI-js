/**
 * Stage 8 Shared Primitives: Production Durable Store Gate, PR CI Anti-Resume Gate,
 * Persistent Cron Dual-Channel Scheduler, Background `<task_notification>` Contract,
 * Durable Event Transport Guard & Server-Side A2UI / Async Task Card (`>15s`) Validation.
 */

import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { isDevEnvironment } from "./config-base.js";

export const ASYNC_TASK_PROMOTION_THRESHOLD_SECONDS = 15.0;
export const MAX_UI_CARD_NODES = 100;
export const MAX_UI_CARD_DEPTH = 12;
export const MAX_UI_CARD_EXPANDED_NODES = 150;

export const ALLOWED_DURABLE_EVENT_TRANSPORTS: ReadonlySet<string> = new Set([
  "redis_streams",
  "kafka",
  "sqlite_queue",
]);

export const ALLOWED_UI_CARD_TYPES: ReadonlySet<string> = new Set([
  "stack",
  "card",
  "metric",
  "badge",
  "table",
  "callout",
  "action_link",
  "async_task_card",
  "export_card",
  "fallback_readonly_card",
]);

const FORBIDDEN_HTML_RE =
  /(?:dangerouslySetInnerHTML|<\s*script\b|javascript\s*:|data\s*:\s*text\/html|on[a-z]+\s*=)/i;
const CTRL_WS_RE = /[\x00-\x1f\x7f\s]+/g;
const HIGH_RISK_TIERS = new Set(["L2", "L3", "L2_HIGH_RISK_WRITE", "L3_FORBIDDEN"]);
const PR_CI_TRIGGERS = new Set(["pr_ci", "ci_pr", "pull_request_ci", "pr_gate"]);

export function isSafeUiUrl(raw: string): boolean {
  const cleaned = raw.replace(CTRL_WS_RE, "").trim();
  if (!cleaned) return false;
  if (cleaned.startsWith("/")) {
    return !cleaned.startsWith("//");
  }
  try {
    const parsed = new URL(cleaned);
    return parsed.protocol === "https:" && Boolean(parsed.host);
  } catch {
    return false;
  }
}

export class ProductionDurabilityError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ProductionDurabilityError";
  }
}

export class PrCiResumeForbiddenError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "PrCiResumeForbiddenError";
  }
}

export class UnsafeEventTransportError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "UnsafeEventTransportError";
  }
}

export class CronDualGuardError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "CronDualGuardError";
  }
}

export class UnsafeUiCardError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "UnsafeUiCardError";
  }
}

export function assertProductionDurableStore(options: {
  environment: string;
  storePath?: string | null;
  databaseUrl?: string | null;
  allowInMemoryInProd?: boolean;
}): void {
  if (isDevEnvironment(options.environment) || options.allowInMemoryInProd) {
    return;
  }
  if (options.databaseUrl && options.databaseUrl.trim()) {
    return;
  }
  const raw = (options.storePath ?? "").trim();
  const low = raw.toLowerCase();
  if (
    !raw ||
    low === ":memory:" ||
    low.startsWith("file::memory:") ||
    (low.startsWith("file:") && /[?&]mode=memory(?:&|$)/.test(low))
  ) {
    throw new ProductionDurabilityError(
      `IN_MEMORY_CHECKPOINTER_FORBIDDEN_IN_PROD: environment='${options.environment}' requires a file-backed SQLite path or PostgreSQL database_url (InMemorySaver forbidden).`,
    );
  }
}

export function assertPrCiFreshSession(options: {
  triggerSource: string;
  sessionId?: string | null;
  resumeFrom?: string | null;
  hasPriorMessages?: boolean;
}): void {
  if (!PR_CI_TRIGGERS.has(options.triggerSource.trim().toLowerCase())) {
    return;
  }
  if (options.sessionId || options.resumeFrom || options.hasPriorMessages) {
    throw new PrCiResumeForbiddenError(
      "PR_CI_SESSION_RESUME_FORBIDDEN: PR CI gate runs MUST start from a fresh session without resuming prior conversation state.",
    );
  }
}

export function assertDurableEventTransport(transportKind: string): string {
  const norm = transportKind.trim().toLowerCase();
  if (norm === "pubsub" || norm === "redis_pubsub" || norm === "ephemeral_pubsub") {
    throw new UnsafeEventTransportError(
      "PUBSUB_FORBIDDEN_FOR_CORE_TICKETS: use Redis Streams (XREADGROUP/XACK/XAUTOCLAIM), Kafka, or SQLite durable queue instead of Pub/Sub.",
    );
  }
  if (!ALLOWED_DURABLE_EVENT_TRANSPORTS.has(norm)) {
    throw new UnsafeEventTransportError(
      `UNSUPPORTED_EVENT_TRANSPORT:${norm}: allowed=${[...ALLOWED_DURABLE_EVENT_TRANSPORTS].sort().join(",")}`,
    );
  }
  return norm;
}

export interface BackgroundTaskNotification {
  readonly task_id: string;
  readonly tool_name: string;
  readonly status: string;
  readonly summary: string;
  readonly xml_message: string;
}

export function formatTaskNotification(options: {
  taskId: string;
  toolName: string;
  status: string;
  summary: string;
  reusedToolUseId?: string | null;
}): BackgroundTaskNotification {
  if (options.reusedToolUseId && options.reusedToolUseId.trim()) {
    throw new Error(
      "TASK_NOTIFICATION_MUST_NOT_REUSE_TOOL_USE_ID: inject background completion as a standalone <task_notification> message without binding to the original tool_use_id.",
    );
  }
  const escapeXmlAttr = (v: string): string =>
    v.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const safeSummary = options.summary
    .replace(/<\s*task_notification\b/gi, "&lt;task_notification")
    .replace(/<\s*\/\s*task_notification\s*>/gi, "&lt;/task_notification&gt;");
  const xml = `<task_notification task_id="${escapeXmlAttr(options.taskId)}" tool="${escapeXmlAttr(options.toolName)}" status="${escapeXmlAttr(options.status)}">${safeSummary}</task_notification>`;
  return Object.freeze({
    task_id: options.taskId,
    tool_name: options.toolName,
    status: options.status,
    summary: safeSummary,
    xml_message: xml,
  });
}

/** Non-blocking foreground/background coordination lock for Cron idle delivery. */
export class NonBlockingIdleLock {
  private locked = false;

  public tryAcquire(): boolean {
    if (this.locked) return false;
    this.locked = true;
    return true;
  }

  public release(): void {
    this.locked = false;
  }

  public get is_locked(): boolean {
    return this.locked;
  }
}

function formatUtcMinuteBucket(dt: Date): string {
  return dt.toISOString().slice(0, 16);
}

export class PersistentCronScheduler {
  public server_credentials_configured: boolean;
  private readonly db: DatabaseSync;
  private closed = false;

  public constructor(
    options: { sqlitePath?: string; serverCredentialsConfigured?: boolean } = {},
  ) {
    this.server_credentials_configured = options.serverCredentialsConfigured ?? false;
    const dbPath = options.sqlitePath ?? ":memory:";
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA busy_timeout = 5000;");
    if (dbPath !== ":memory:") {
      this.db.exec("PRAGMA journal_mode = WAL;");
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS meowcore_cron_state (
        job_id TEXT PRIMARY KEY,
        last_fired_minute TEXT NOT NULL,
        updated_at_utc TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS meowcore_cron_queue (
        queue_id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_id TEXT NOT NULL,
        fired_minute TEXT NOT NULL,
        dry_run INTEGER NOT NULL,
        payload_json TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'queued'
      );
    `);
  }

  public close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }

  public setServerCredentialsConfigured(configured: boolean): void {
    this.server_credentials_configured = Boolean(configured);
  }

  public lastFiredMinute(jobId: string): string | null {
    const row = this.db
      .prepare("SELECT last_fired_minute FROM meowcore_cron_state WHERE job_id = ?")
      .get(jobId) as { last_fired_minute: string } | undefined;
    return row ? String(row.last_fired_minute) : null;
  }

  public pendingCount(): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS cnt FROM meowcore_cron_queue WHERE status = 'queued'")
      .get() as { cnt: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  public enqueueDueJob(options: {
    jobId: string;
    tier?: string;
    dryRun?: boolean;
    nowUtc?: Date;
    payload?: Record<string, unknown>;
  }): Record<string, unknown> {
    const tier = (options.tier ?? "L0_READ").trim().toUpperCase();
    const dryRun = options.dryRun ?? true;
    if (tier.includes("L2") || tier.includes("L3") || tier.includes("FORBIDDEN") || tier.includes("MUTATE")) {
      throw new CronDualGuardError(
        `CRON_L2_FORBIDDEN: unattended cron '${options.jobId}' cannot execute '${tier}' mutations.`,
      );
    }
    if (!dryRun && !this.server_credentials_configured) {
      throw new CronDualGuardError(
        `CRON_MISSING_SERVER_CREDS: cron '${options.jobId}' requested dryRun=false without server credentials.`,
      );
    }
    const ts = options.nowUtc ?? new Date();
    const minuteBucket = formatUtcMinuteBucket(ts);
    const prev = this.lastFiredMinute(options.jobId);
    if (prev === minuteBucket) {
      return {
        job_id: options.jobId,
        enqueued: false,
        deduplicated: true,
        minute_bucket: minuteBucket,
        dry_run: dryRun,
        real_send: false,
      };
    }
    this.db
      .prepare(
        `INSERT INTO meowcore_cron_state (job_id, last_fired_minute, updated_at_utc)
         VALUES (?, ?, ?)
         ON CONFLICT(job_id) DO UPDATE SET
           last_fired_minute = excluded.last_fired_minute,
           updated_at_utc = excluded.updated_at_utc`,
      )
      .run(options.jobId, minuteBucket, ts.toISOString());
    const ins = this.db
      .prepare(
        `INSERT INTO meowcore_cron_queue (job_id, fired_minute, dry_run, payload_json, status)
         VALUES (?, ?, ?, ?, 'queued')`,
      )
      .run(options.jobId, minuteBucket, dryRun ? 1 : 0, JSON.stringify(options.payload ?? {}));
    return {
      job_id: options.jobId,
      queue_id: Number(ins.lastInsertRowid ?? 0),
      enqueued: true,
      deduplicated: false,
      minute_bucket: minuteBucket,
      dry_run: dryRun,
      real_send: !dryRun,
    };
  }

  public tryDeliverWhenIdle(options: {
    idleLock: NonBlockingIdleLock;
    handler: (item: Record<string, unknown>) => void;
    maxItems?: number;
  }): Record<string, unknown> {
    if (!options.idleLock.tryAcquire()) {
      return { acquired: false, delivered: 0, deferred: true };
    }
    let delivered = 0;
    try {
      const rows = this.db
        .prepare(
          `SELECT queue_id, job_id, fired_minute, dry_run, payload_json
           FROM meowcore_cron_queue WHERE status = 'queued'
           ORDER BY queue_id ASC LIMIT ?`,
        )
        .all(Math.max(1, Math.trunc(options.maxItems ?? 10))) as Array<{
        queue_id: number;
        job_id: string;
        fired_minute: string;
        dry_run: number;
        payload_json: string;
      }>;
      for (const r of rows) {
        const item = {
          queue_id: Number(r.queue_id),
          job_id: String(r.job_id),
          fired_minute: String(r.fired_minute),
          dry_run: Boolean(r.dry_run),
          payload: JSON.parse(String(r.payload_json)) as Record<string, unknown>,
        };
        options.handler(item);
        this.db.prepare("UPDATE meowcore_cron_queue SET status = 'delivered' WHERE queue_id = ?").run(item.queue_id);
        delivered += 1;
      }
      return { acquired: true, delivered, deferred: false };
    } finally {
      options.idleLock.release();
    }
  }
}

export function buildAsyncTaskCard(options: {
  taskId: string;
  title: string;
  elapsedSeconds: number;
  statusUrl: string;
  streamUrl?: string | null;
  cancellable?: boolean;
}): Record<string, unknown> {
  return {
    surfaceId: `async_${options.taskId}`,
    nodes: [
      {
        id: "root",
        type: "async_task_card",
        title: options.title.slice(0, 160),
        props: {
          task_id: options.taskId,
          status: "running_in_background",
          elapsed_seconds: Math.round(options.elapsedSeconds * 1000) / 1000,
          threshold_seconds: ASYNC_TASK_PROMOTION_THRESHOLD_SECONDS,
          status_url: options.statusUrl,
          stream_url: options.streamUrl ?? null,
          cancellable: options.cancellable ?? true,
          optimistic_update_allowed: false,
        },
        children: [],
      },
    ],
  };
}

export function validateUiCard(
  card: Record<string, unknown>,
  options: { strict?: boolean } = {},
): { ok: boolean; warnings: string[]; surface: Record<string, unknown> } {
  const strict = options.strict ?? false;
  const serialized = JSON.stringify(card);
  if (FORBIDDEN_HTML_RE.test(serialized)) {
    if (strict) {
      throw new UnsafeUiCardError(
        "UNSAFE_UI_CARD_HTML_OR_SCRIPT: raw HTML, dangerouslySetInnerHTML, or javascript: forbidden.",
      );
    }
    return {
      ok: false,
      warnings: ["BLOCKED_UNSAFE_HTML_OR_SCRIPT"],
      surface: {
        surfaceId: String(card["surfaceId"] || "fallback"),
        nodes: [
          {
            id: "root",
            type: "fallback_readonly_card",
            title: "Sanitized Readonly Card",
            props: { reason: "BLOCKED_UNSAFE_HTML_OR_SCRIPT" },
            children: [],
          },
        ],
      },
    };
  }
  const rawNodes = card["nodes"];
  if (!Array.isArray(rawNodes) || rawNodes.length === 0) {
    if (strict) throw new UnsafeUiCardError("UI_CARD_MISSING_NODES");
    return {
      ok: false,
      warnings: ["UI_CARD_MISSING_NODES"],
      surface: {
        surfaceId: String(card["surfaceId"] || "fallback"),
        nodes: [
          {
            id: "root",
            type: "fallback_readonly_card",
            title: "Fallback Card",
            props: { reason: "UI_CARD_MISSING_NODES" },
            children: [],
          },
        ],
      },
    };
  }
  if (rawNodes.length > MAX_UI_CARD_NODES) {
    if (strict) throw new UnsafeUiCardError(`UI_CARD_TOO_MANY_NODES:${rawNodes.length}>${MAX_UI_CARD_NODES}`);
    return {
      ok: false,
      warnings: [`UI_CARD_TOO_MANY_NODES:${rawNodes.length}`],
      surface: {
        surfaceId: String(card["surfaceId"] || "fallback"),
        nodes: [
          {
            id: "root",
            type: "fallback_readonly_card",
            title: "Fallback Card",
            props: { reason: "UI_CARD_TOO_MANY_NODES" },
            children: [],
          },
        ],
      },
    };
  }
  const sanitizedNodes: Array<Record<string, unknown>> = [];
  const warnings: string[] = [];
  const byId = new Map<string, Record<string, unknown>>();
  for (const rawNode of rawNodes) {
    if (!rawNode || typeof rawNode !== "object" || Array.isArray(rawNode)) continue;
    const node = rawNode as Record<string, unknown>;
    const nid = String(node["id"] ?? "");
    let ntype = String(node["type"] ?? "");
    if (!nid || byId.has(nid)) {
      if (strict) throw new UnsafeUiCardError(`INVALID_OR_DUPLICATE_NODE_ID:${nid}`);
      warnings.push(`DUPLICATE_OR_EMPTY_ID:${nid}`);
      continue;
    }
    let props: Record<string, unknown> =
      node["props"] && typeof node["props"] === "object" && !Array.isArray(node["props"])
        ? { ...(node["props"] as Record<string, unknown>) }
        : {};
    if (!ALLOWED_UI_CARD_TYPES.has(ntype)) {
      if (strict) throw new UnsafeUiCardError(`UNKNOWN_UI_CARD_TYPE:${ntype}`);
      warnings.push(`DEGRADED_UNKNOWN_TYPE:${ntype}`);
      props = { original_type: ntype };
      ntype = "fallback_readonly_card";
    }
    if (ntype === "action_link") {
      const href = String(props["href"] ?? "");
      if (!isSafeUiUrl(href)) {
        if (strict) throw new UnsafeUiCardError(`UNSAFE_ACTION_LINK_URL:${href.slice(0, 40)}`);
        warnings.push("BLOCKED_UNSAFE_ACTION_LINK");
        ntype = "fallback_readonly_card";
        props = { reason: "BLOCKED_UNSAFE_ACTION_LINK" };
      }
    }
    if (ntype === "async_task_card") {
      for (const urlKey of ["status_url", "statusUrl", "stream_url", "streamUrl"]) {
        const rawU = props[urlKey];
        if (typeof rawU === "string" && rawU.trim() && !isSafeUiUrl(rawU)) {
          if (strict) {
            throw new UnsafeUiCardError(`UNSAFE_ASYNC_CARD_URL:${urlKey}:${rawU.slice(0, 40)}`);
          }
          warnings.push(`BLOCKED_UNSAFE_ASYNC_URL:${nid}:${urlKey}`);
          delete props[urlKey];
        }
      }
    }
    const rawTier = String(props["permission_tier"] ?? props["risk_tier"] ?? "")
      .trim()
      .toUpperCase();
    if (
      props["optimistic_update_allowed"] === true &&
      (HIGH_RISK_TIERS.has(rawTier) || ntype === "async_task_card")
    ) {
      if (strict) {
        throw new UnsafeUiCardError(
          `OPTIMISTIC_UI_FORBIDDEN_FOR_HIGH_RISK:${nid}:${rawTier || ntype}`,
        );
      }
      warnings.push(`FORCED_NO_OPTIMISTIC_UI:${nid}`);
      props["optimistic_update_allowed"] = false;
    }
    const sanitizedNode: Record<string, unknown> = {
      id: nid,
      type: ntype,
      title: String(node["title"] ?? "").slice(0, 200),
      props,
      children: Array.isArray(node["children"])
        ? (node["children"] as unknown[]).filter((c): c is string => typeof c === "string")
        : [],
    };
    byId.set(nid, sanitizedNode);
    sanitizedNodes.push(sanitizedNode);
  }
  if (!byId.has("root")) {
    if (strict) throw new UnsafeUiCardError("UI_CARD_MISSING_ROOT");
    warnings.push("UI_CARD_MISSING_ROOT");
    return {
      ok: false,
      warnings,
      surface: {
        surfaceId: String(card["surfaceId"] || "fallback"),
        nodes: [
          {
            id: "root",
            type: "fallback_readonly_card",
            title: "Fallback Card",
            props: { reason: "UI_CARD_MISSING_ROOT" },
            children: [],
          },
        ],
      },
    };
  }
  const visiting = new Set<string>();
  const treeErrors: string[] = [];
  let expandedVisits = 0;
  let budgetExceeded = false;
  const dfs = (nodeId: string, depth = 0): void => {
    if (visiting.has(nodeId)) {
      treeErrors.push(`UI_CARD_CYCLE_DETECTED:${nodeId}`);
      return;
    }
    if (depth > MAX_UI_CARD_DEPTH) {
      treeErrors.push(`UI_CARD_DEPTH_EXCEEDED:${nodeId}:${depth}`);
      return;
    }
    expandedVisits += 1;
    if (expandedVisits > MAX_UI_CARD_EXPANDED_NODES) {
      if (!budgetExceeded) {
        budgetExceeded = true;
        treeErrors.push(`UI_CARD_DAG_EXPANSION_BUDGET_EXCEEDED:${MAX_UI_CARD_EXPANDED_NODES}`);
      }
      return;
    }
    visiting.add(nodeId);
    const cur = byId.get(nodeId);
    const children = Array.isArray(cur?.["children"]) ? (cur["children"] as string[]) : [];
    for (const childId of children) {
      if (!byId.has(childId)) {
        treeErrors.push(`UI_CARD_DANGLING_CHILD:${nodeId}->${childId}`);
      } else {
        dfs(childId, depth + 1);
        if (budgetExceeded) break;
      }
    }
    visiting.delete(nodeId);
  };
  dfs("root", 0);
  if (treeErrors.length > 0) {
    if (strict) throw new UnsafeUiCardError(treeErrors.join("; "));
    warnings.push(...treeErrors);
    return {
      ok: false,
      warnings,
      surface: {
        surfaceId: String(card["surfaceId"] || "fallback"),
        nodes: [
          {
            id: "root",
            type: "fallback_readonly_card",
            title: "Fallback Card",
            props: { reason: treeErrors[0], errors: treeErrors },
            children: [],
          },
        ],
      },
    };
  }
  return {
    ok: warnings.length === 0,
    warnings,
    surface: {
      surfaceId: String(card["surfaceId"] || "surface"),
      nodes: sanitizedNodes,
    },
  };
}
