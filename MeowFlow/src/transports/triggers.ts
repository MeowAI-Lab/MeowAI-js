/**
 * Event-driven triggers: Webhook HMAC dedup, DurableStreamQueue (+DLQ) & Always-On Cron dual guard.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  CronDualGuardError,
  type NonBlockingIdleLock,
  PersistentCronScheduler,
  assertDurableEventTransport,
} from "@meowai/core";

import { PolicyDeniedError } from "../domain/errors.js";
import { PermissionTier } from "../domain/models.js";
import { type ClockPort, SystemClock } from "../domain/ports.js";

function buildWebhookDedupKey(turnId: string, callId: string): string {
  return `${turnId.length}:${turnId}:${callId.length}:${callId}`;
}

export interface SyncRedisSetNxLike {
  set(key: string, value: string, options: { nx: boolean; ex: number }): unknown;
}

export type AsyncRedisSetNxLike =
  | {
      set(
        key: string,
        value: string,
        exFlag: "EX",
        ttlSeconds: number,
        nxFlag: "NX",
      ): Promise<unknown>;
    }
  | {
      set(key: string, value: string, options: { nx: boolean; ex: number }): Promise<unknown>;
    };

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (
    value !== null &&
    (typeof value === "object" || typeof value === "function") &&
    "then" in value
  );
}

function timingSafeHexEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function isKnownAsyncRedisClient(client: SyncRedisSetNxLike | AsyncRedisSetNxLike): boolean {
  const rawSet = client.set as unknown as { constructor?: { name?: string }; length?: number };
  if (rawSet?.constructor?.name === "AsyncFunction") {
    return true;
  }
  const rec = client as unknown as Record<string, unknown>;
  // Real ioredis & node-redis clients expose lifecycle properties/methods
  if (
    "status" in rec ||
    "isReady" in rec ||
    "isOpen" in rec ||
    "commandsExecutor" in rec ||
    typeof rec["defineCommand"] === "function" ||
    typeof rec["quit"] === "function"
  ) {
    return true;
  }
  // 5-arg ioredis-style set(key, val, "EX", ttl, "NX") cannot be called synchronously with 3 args
  if (typeof rawSet?.length === "number" && rawSet.length >= 4) {
    return true;
  }
  return false;
}

function detectRedisWireStyle(
  client: SyncRedisSetNxLike | AsyncRedisSetNxLike,
  explicit: "auto" | "ioredis" | "node-redis",
): "ioredis" | "node-redis" | "options_lower" {
  if (explicit === "ioredis" || explicit === "node-redis") {
    return explicit;
  }
  const rec = client as unknown as Record<string, unknown>;
  if ("isReady" in rec || "isOpen" in rec || "commandsExecutor" in rec) {
    return "node-redis";
  }
  if ("status" in rec || typeof rec["defineCommand"] === "function") {
    return "ioredis";
  }
  const rawSet = client.set as (...args: unknown[]) => unknown;
  return rawSet.length === 3 ? "options_lower" : "ioredis";
}

export class WebhookHmacVerifier {
  private readonly secret: Buffer;
  private readonly maxAgeSeconds: number;
  private readonly clock: ClockPort;
  private readonly requireTimestamp: boolean;
  private readonly dedupTtlSeconds: number;
  private readonly maxSeenKeys: number;
  private readonly seenKeys = new Map<string, number>();
  private sqliteDb: DatabaseSync | null = null;
  private readonly redisClient: SyncRedisSetNxLike | AsyncRedisSetNxLike | null;
  private readonly redisStyle: "auto" | "ioredis" | "node-redis";

  public constructor(options: {
    secret: string;
    maxAgeSeconds?: number;
    clock?: ClockPort | null;
    requireTimestamp?: boolean;
    sqlitePath?: string | null;
    redisClient?: SyncRedisSetNxLike | AsyncRedisSetNxLike | null;
    redisStyle?: "auto" | "ioredis" | "node-redis";
    dedupTtlSeconds?: number;
    maxSeenKeys?: number;
  }) {
    if (!options.secret || options.secret.trim().length === 0) {
      throw new PolicyDeniedError("WebhookHmacVerifier requires a non-empty HMAC secret.", {
        ruleId: "WEBHOOK_SECRET_EMPTY",
      });
    }
    this.secret = Buffer.from(options.secret, "utf8");
    this.maxAgeSeconds = Math.max(1, Math.trunc(options.maxAgeSeconds ?? 300));
    this.clock = options.clock ?? new SystemClock();
    this.requireTimestamp = options.requireTimestamp ?? true;
    this.dedupTtlSeconds = Math.max(1, Math.trunc(options.dedupTtlSeconds ?? 86_400));
    this.maxSeenKeys = Math.max(64, Math.trunc(options.maxSeenKeys ?? 50_000));
    if (options.sqlitePath !== undefined && options.sqlitePath !== null) {
      if (options.sqlitePath !== ":memory:") {
        fs.mkdirSync(path.dirname(path.resolve(options.sqlitePath)), { recursive: true });
      }
      const db = new DatabaseSync(options.sqlitePath);
      if (options.sqlitePath !== ":memory:") {
        db.exec("PRAGMA journal_mode = WAL;");
      }
      db.exec("PRAGMA busy_timeout = 5000;");
      db.exec(`
        CREATE TABLE IF NOT EXISTS webhook_dedup_markers (
          dedup_key TEXT PRIMARY KEY,
          expires_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_webhook_dedup_expires
          ON webhook_dedup_markers (expires_at_ms);
      `);
      this.sqliteDb = db;
    }
    this.redisClient = options.redisClient ?? null;
    this.redisStyle = options.redisStyle ?? "auto";
  }

  public close(): void {
    if (this.sqliteDb !== null) {
      this.sqliteDb.close();
      this.sqliteDb = null;
    }
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public sign(
    rawBody: Uint8Array | string,
    options: { timestamp?: number | null; turnId?: string | null; callId?: string | null } = {},
  ): string {
    const bodyBuf =
      typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : Buffer.from(rawBody);
    const prefixParts: Buffer[] = [];
    if (options.timestamp != null) {
      prefixParts.push(Buffer.from(`${Math.trunc(options.timestamp)}.`, "ascii"));
    }
    if (options.turnId != null && options.callId != null) {
      const t = options.turnId;
      const c = options.callId;
      prefixParts.push(Buffer.from(`${t.length}:${t}.${c.length}:${c}.`, "utf8"));
    }
    prefixParts.push(bodyBuf);
    const payload = prefixParts.length === 1 ? bodyBuf : Buffer.concat(prefixParts);
    return crypto.createHmac("sha256", this.secret).update(payload).digest("hex");
  }

  private verifyTimestampAndSignature(options: {
    rawBody: Uint8Array | string;
    signatureHex: string;
    timestamp?: number | null;
    turnId?: string | null;
    callId?: string | null;
  }): void {
    if (options.timestamp == null) {
      if (this.requireTimestamp) {
        throw new PolicyDeniedError(
          "Webhook request missing required anti-replay timestamp.",
          { ruleId: "WEBHOOK_TIMESTAMP_MISSING" },
        );
      }
    } else {
      if (!Number.isFinite(options.timestamp)) {
        throw new PolicyDeniedError("Webhook timestamp is not a finite number.", {
          ruleId: "WEBHOOK_TIMESTAMP_INVALID",
        });
      }
      const nowUnix = Math.floor(this.clock.nowUtc().getTime() / 1000);
      if (Math.abs(nowUnix - Math.trunc(options.timestamp)) > this.maxAgeSeconds) {
        throw new PolicyDeniedError(
          `Webhook timestamp outside ±${this.maxAgeSeconds}s anti-replay window.`,
          { ruleId: "WEBHOOK_TIMESTAMP_EXPIRED" },
        );
      }
    }

    const sigClean = options.signatureHex.trim().toLowerCase();
    const expectedBound = this.sign(options.rawBody, {
      timestamp: options.timestamp,
      turnId: options.turnId,
      callId: options.callId,
    });
    if (timingSafeHexEqual(expectedBound, sigClean)) {
      return;
    }
    throw new PolicyDeniedError("Webhook HMAC-SHA256 signature verification failed.", {
      ruleId: "WEBHOOK_HMAC_INVALID",
    });
  }

  private claimLocalDedupKey(composite: string): boolean {
    const nowMs = this.clock.nowUtc().getTime();
    const expiresAtMs = nowMs + this.dedupTtlSeconds * 1000;
    if (this.sqliteDb !== null) {
      const db = this.sqliteDb;
      db.exec("BEGIN IMMEDIATE;");
      try {
        // Prune expired TTL entries so the dedup table stays bounded over long uptimes.
        db.prepare("DELETE FROM webhook_dedup_markers WHERE expires_at_ms <= ?").run(nowMs);
        const existing = db
          .prepare("SELECT expires_at_ms FROM webhook_dedup_markers WHERE dedup_key = ?")
          .get(composite) as { expires_at_ms: number } | undefined;
        if (existing !== undefined) {
          db.exec("COMMIT;");
          return false;
        }
        const countRow = db
          .prepare("SELECT COUNT(*) AS cnt FROM webhook_dedup_markers")
          .get() as { cnt: number };
        if (countRow.cnt >= this.maxSeenKeys) {
          const toEvict = countRow.cnt - this.maxSeenKeys + 1;
          db.prepare(
            "DELETE FROM webhook_dedup_markers WHERE dedup_key IN (" +
              "SELECT dedup_key FROM webhook_dedup_markers ORDER BY expires_at_ms ASC LIMIT ?" +
              ")",
          ).run(toEvict);
        }
        db.prepare(
          "INSERT INTO webhook_dedup_markers(dedup_key, expires_at_ms) VALUES (?, ?)",
        ).run(composite, expiresAtMs);
        db.exec("COMMIT;");
        return true;
      } catch (err) {
        try {
          db.exec("ROLLBACK;");
        } catch {
          // ignore rollback error
        }
        throw err;
      }
    }
    const existingExp = this.seenKeys.get(composite);
    if (existingExp !== undefined && existingExp > nowMs) {
      return false;
    }
    if (this.seenKeys.size >= this.maxSeenKeys) {
      for (const [k, exp] of this.seenKeys.entries()) {
        if (exp <= nowMs) this.seenKeys.delete(k);
      }
      while (this.seenKeys.size >= this.maxSeenKeys) {
        const oldest = this.seenKeys.keys().next().value;
        if (oldest === undefined) break;
        this.seenKeys.delete(oldest);
      }
    }
    this.seenKeys.set(composite, expiresAtMs);
    return true;
  }

  private claimDedupKey(turnId: string, callId: string): boolean {
    const composite = buildWebhookDedupKey(turnId, callId);
    if (this.redisClient !== null) {
      if (isKnownAsyncRedisClient(this.redisClient)) {
        throw new Error("ASYNC_REDIS_CLIENT_REQUIRES_verifyAndDedupAsync");
      }
      const redisKey = `meowflow:webhook:dedup:${composite}`;
      const setFn = this.redisClient.set as (
        key: string,
        value: string,
        options: { nx: boolean; ex: number },
      ) => unknown;
      const acquired = setFn.call(this.redisClient, redisKey, "1", {
        nx: true,
        ex: this.dedupTtlSeconds,
      });
      if (isThenable(acquired)) {
        if (typeof (acquired as { then?: unknown }).then === "function") {
          void Promise.resolve(acquired).catch(() => {});
        }
        throw new Error("ASYNC_REDIS_CLIENT_REQUIRES_verifyAndDedupAsync");
      }
      return Boolean(acquired);
    }
    return this.claimLocalDedupKey(composite);
  }

  private async claimDedupKeyAsync(turnId: string, callId: string): Promise<boolean> {
    const composite = buildWebhookDedupKey(turnId, callId);
    if (this.redisClient !== null) {
      const redisKey = `meowflow:webhook:dedup:${composite}`;
      const rawSet = this.redisClient.set as (...args: unknown[]) => unknown;
      const style = detectRedisWireStyle(this.redisClient, this.redisStyle);
      let acquired: unknown;
      if (style === "node-redis") {
        acquired = await rawSet.call(this.redisClient, redisKey, "1", {
          NX: true,
          EX: this.dedupTtlSeconds,
        });
      } else if (style === "options_lower") {
        acquired = await rawSet.call(this.redisClient, redisKey, "1", {
          nx: true,
          ex: this.dedupTtlSeconds,
        });
      } else {
        acquired = await rawSet.call(
          this.redisClient,
          redisKey,
          "1",
          "EX",
          this.dedupTtlSeconds,
          "NX",
        );
      }
      return Boolean(acquired);
    }
    return this.claimLocalDedupKey(composite);
  }

  public verifyAndDedup(options: {
    rawBody: Uint8Array | string;
    signatureHex: string;
    turnId: string;
    callId: string;
    timestamp?: number | null;
  }): boolean {
    if (!options.turnId.trim() || !options.callId.trim()) {
      throw new PolicyDeniedError("Webhook request requires non-empty turnId and callId.", {
        ruleId: "WEBHOOK_DEDUP_KEY_MISSING",
      });
    }
    this.verifyTimestampAndSignature(options);
    return this.claimDedupKey(options.turnId, options.callId);
  }

  public async verifyAndDedupAsync(options: {
    rawBody: Uint8Array | string;
    signatureHex: string;
    turnId: string;
    callId: string;
    timestamp?: number | null;
  }): Promise<boolean> {
    if (!options.turnId.trim() || !options.callId.trim()) {
      throw new PolicyDeniedError("Webhook request requires non-empty turnId and callId.", {
        ruleId: "WEBHOOK_DEDUP_KEY_MISSING",
      });
    }
    this.verifyTimestampAndSignature(options);
    return await this.claimDedupKeyAsync(options.turnId, options.callId);
  }
}

export interface StreamMessage {
  readonly event_id: string;
  readonly payload: Record<string, unknown>;
  attempts: number;
  readonly redis_entry_id?: string;
}

export interface RedisStreamsClientLike {
  xadd(stream: string, id: string, ...args: string[]): Promise<string>;
  xgroup?(...args: string[]): Promise<unknown>;
  xreadgroup?(...args: unknown[]): Promise<unknown>;
  xautoclaim?(...args: unknown[]): Promise<unknown>;
  xack(stream: string, group: string, ...ids: string[]): Promise<number>;
  quit?(): Promise<unknown>;
}

export class DurableStreamQueue {
  public readonly max_delivery_attempts: number;
  public readonly stream_key: string;
  public readonly dlq_stream_key: string;
  public readonly consumer_group: string;
  public readonly consumer_name: string;
  public readonly transport_kind: string;
  private readonly maxRetained: number;
  private readonly seenEventIds = new Set<string>();
  private readonly deliveryAttempts = new Map<string, number>();
  private readonly pending: StreamMessage[] = [];
  private readonly inFlight = new Map<string, StreamMessage>();
  private redisClient: RedisStreamsClientLike | null;
  private readonly redisUrl: string | null;
  public readonly acked_ids: string[] = [];
  public readonly dlq: StreamMessage[] = [];

  public constructor(
    options: {
      maxDeliveryAttempts?: number;
      maxRetained?: number;
      redisClient?: RedisStreamsClientLike | null;
      redisUrl?: string | null;
      streamKey?: string;
      dlqStreamKey?: string;
      consumerGroup?: string;
      consumerName?: string;
      transportKind?: string;
    } = {},
  ) {
    this.transport_kind = assertDurableEventTransport(options.transportKind ?? "redis_streams");
    this.max_delivery_attempts = options.maxDeliveryAttempts ?? 3;
    this.maxRetained = Math.max(64, options.maxRetained ?? 10_000);
    this.redisClient = options.redisClient ?? null;
    this.redisUrl = options.redisUrl ?? null;
    this.stream_key = options.streamKey ?? "meowflow:events";
    this.dlq_stream_key = options.dlqStreamKey ?? `${this.stream_key}:dlq`;
    this.consumer_group = options.consumerGroup ?? "meowflow_workers";
    this.consumer_name = options.consumerName ?? "worker_1";
  }

  public get backlogCount(): number {
    return this.pending.length + this.inFlight.size;
  }

  private async resolveRedisClient(): Promise<RedisStreamsClientLike | null> {
    if (this.redisClient !== null) return this.redisClient;
    if (!this.redisUrl) return null;
    try {
      const modName = "ioredis";
      const mod = (await import(modName)) as {
        default?: new (url: string) => RedisStreamsClientLike;
        Redis?: new (url: string) => RedisStreamsClientLike;
      };
      const Ctor = mod.default ?? mod.Redis;
      if (!Ctor) return null;
      this.redisClient = new Ctor(this.redisUrl);
      return this.redisClient;
    } catch {
      return null;
    }
  }

  public publish(options: { eventId: string; payload: Record<string, unknown> }): boolean {
    if (this.seenEventIds.has(options.eventId)) return false;
    if (this.seenEventIds.size >= this.maxRetained) {
      const oldest = this.seenEventIds.values().next().value;
      if (oldest !== undefined) this.seenEventIds.delete(oldest);
    }
    this.seenEventIds.add(options.eventId);
    this.pending.push({
      event_id: options.eventId,
      payload: { ...options.payload },
      attempts: 0,
    });
    return true;
  }

  public async publishAsync(options: {
    eventId: string;
    payload: Record<string, unknown>;
  }): Promise<boolean> {
    const added = this.publish(options);
    if (!added) return false;
    const redis = await this.resolveRedisClient();
    if (redis !== null) {
      await redis.xadd(
        this.stream_key,
        "*",
        "event_id",
        options.eventId,
        "payload",
        JSON.stringify(options.payload),
      );
    }
    return true;
  }

  private bumpAttempts(eventId: string): number {
    const prev = this.deliveryAttempts.get(eventId) ?? 0;
    const next = prev + 1;
    if (!this.deliveryAttempts.has(eventId) && this.deliveryAttempts.size >= this.maxRetained) {
      const oldest = this.deliveryAttempts.keys().next().value;
      if (oldest !== undefined) this.deliveryAttempts.delete(oldest);
    }
    // Re-insert so Map maintains insertion/LRU order
    this.deliveryAttempts.delete(eventId);
    this.deliveryAttempts.set(eventId, next);
    return next;
  }

  private decodeRedisEntry(entryId: string, fields: readonly string[] | Record<string, unknown>): StreamMessage {
    let eventId = entryId;
    let payload: Record<string, unknown> = {};
    if (Array.isArray(fields)) {
      for (let i = 0; i + 1 < fields.length; i += 2) {
        if (fields[i] === "event_id") eventId = String(fields[i + 1]);
        if (fields[i] === "payload") {
          try {
            const parsed = JSON.parse(String(fields[i + 1]));
            payload = parsed && typeof parsed === "object" && !Array.isArray(parsed)
              ? (parsed as Record<string, unknown>)
              : { data: parsed };
          } catch {
            payload = { raw: String(fields[i + 1]) };
          }
        }
      }
    } else if (fields && typeof fields === "object") {
      const rec = fields as Record<string, unknown>;
      if (typeof rec["event_id"] === "string") eventId = rec["event_id"];
      if (typeof rec["payload"] === "string") {
        try {
          const parsed = JSON.parse(rec["payload"]);
          payload = parsed && typeof parsed === "object" && !Array.isArray(parsed)
            ? (parsed as Record<string, unknown>)
            : { data: parsed };
        } catch {
          payload = { raw: rec["payload"] };
        }
      } else if (rec["payload"] && typeof rec["payload"] === "object") {
        payload = rec["payload"] as Record<string, unknown>;
      }
    }
    const attempts = this.bumpAttempts(eventId);
    const msg: StreamMessage = {
      event_id: eventId,
      payload,
      attempts,
      redis_entry_id: entryId,
    };
    this.inFlight.set(msg.event_id, msg);
    return msg;
  }

  public readNext(): StreamMessage | null {
    const msg = this.pending.shift();
    if (!msg) return null;
    msg.attempts = this.bumpAttempts(msg.event_id);
    this.inFlight.set(msg.event_id, msg);
    return msg;
  }

  public async readGroupAsync(
    options: { count?: number; blockMs?: number } = {},
  ): Promise<StreamMessage[]> {
    const count = Math.max(1, Math.trunc(options.count ?? 10));
    const redis = await this.resolveRedisClient();
    if (redis !== null && typeof redis.xreadgroup === "function") {
      const res = (await redis.xreadgroup(
        "GROUP",
        this.consumer_group,
        this.consumer_name,
        "COUNT",
        count,
        "BLOCK",
        Math.max(1, Math.trunc(options.blockMs ?? 10)),
        "STREAMS",
        this.stream_key,
        ">",
      )) as Array<[string, Array<[string, string[] | Record<string, unknown>]>]> | null;
      const out: StreamMessage[] = [];
      if (Array.isArray(res)) {
        for (const streamPair of res) {
          const entries = streamPair?.[1];
          if (!Array.isArray(entries)) continue;
          for (const [entryId, fields] of entries) {
            out.push(this.decodeRedisEntry(entryId, fields));
          }
        }
      }
      return out;
    }
    const out: StreamMessage[] = [];
    for (let i = 0; i < count; i += 1) {
      const m = this.readNext();
      if (!m) break;
      out.push(m);
    }
    return out;
  }

  public async claimStaleAsync(
    options: { minIdleMs?: number; count?: number; startId?: string } = {},
  ): Promise<StreamMessage[]> {
    const redis = await this.resolveRedisClient();
    if (redis === null || typeof redis.xautoclaim !== "function") return [];
    const res = (await redis.xautoclaim(
      this.stream_key,
      this.consumer_group,
      this.consumer_name,
      Math.max(1, Math.trunc(options.minIdleMs ?? 60_000)),
      options.startId ?? "0-0",
      "COUNT",
      Math.max(1, Math.trunc(options.count ?? 10)),
    )) as [string, Array<[string, string[] | Record<string, unknown>]>] | null;
    const entries = Array.isArray(res) ? res[1] : null;
    if (!Array.isArray(entries)) return [];
    return entries.map(([entryId, fields]) => this.decodeRedisEntry(entryId, fields));
  }

  public async readNextAsync(): Promise<StreamMessage | null> {
    const localMsg = this.readNext();
    if (localMsg !== null) return localMsg;
    const batch = await this.readGroupAsync({ count: 1, blockMs: 1 });
    return batch[0] ?? null;
  }

  public ack(eventId: string): void {
    if (this.inFlight.delete(eventId)) {
      this.deliveryAttempts.delete(eventId);
      if (this.acked_ids.length >= this.maxRetained) {
        this.acked_ids.shift();
      }
      this.acked_ids.push(eventId);
    }
  }

  public async ackAsync(eventId: string): Promise<void> {
    const msg = this.inFlight.get(eventId);
    this.ack(eventId);
    const redis = await this.resolveRedisClient();
    if (redis !== null && msg?.redis_entry_id) {
      await redis.xack(this.stream_key, this.consumer_group, msg.redis_entry_id);
    }
  }

  public nack(eventId: string): boolean {
    const msg = this.inFlight.get(eventId);
    if (!msg) return false;
    this.inFlight.delete(eventId);
    if (msg.attempts >= this.max_delivery_attempts) {
      this.deliveryAttempts.delete(eventId);
      if (this.dlq.length >= this.maxRetained) {
        this.dlq.shift();
      }
      this.dlq.push(msg);
      return true;
    }
    this.pending.push(msg);
    return false;
  }

  public async nackAsync(eventId: string, reason = "handler_failed"): Promise<boolean> {
    const msg = this.inFlight.get(eventId);
    if (!msg) return false;
    const redis = await this.resolveRedisClient();
    // In Redis Streams mode, do NOT pollute local in-memory `pending` on retry:
    // leave the entry un-acked in Redis PEL so XAUTOCLAIM reclaims it across workers!
    if (redis !== null && msg.redis_entry_id) {
      this.inFlight.delete(eventId);
      if (msg.attempts >= this.max_delivery_attempts) {
        this.deliveryAttempts.delete(eventId);
        if (this.dlq.length >= this.maxRetained) {
          this.dlq.shift();
        }
        this.dlq.push(msg);
        await redis.xadd(
          this.dlq_stream_key,
          "*",
          "event_id",
          msg.event_id,
          "attempts",
          String(msg.attempts),
          "reason",
          reason,
          "payload",
          JSON.stringify(msg.payload),
        );
        await redis.xack(this.stream_key, this.consumer_group, msg.redis_entry_id);
        return true;
      }
      return false;
    }
    const movedToDlq = this.nack(eventId);
    if (movedToDlq && redis !== null) {
      await redis.xadd(
        this.dlq_stream_key,
        "*",
        "event_id",
        msg.event_id,
        "attempts",
        String(msg.attempts),
        "reason",
        reason,
        "payload",
        JSON.stringify(msg.payload),
      );
    }
    return movedToDlq;
  }
}

export class AlwaysOnCronGuard {
  public server_credentials_configured: boolean;
  private readonly clock: ClockPort;
  private readonly lastFiredMap = new Map<string, number>();
  private readonly maxTrackedJobs = 10_000;
  private readonly scheduler: PersistentCronScheduler;

  public constructor(
    options: {
      serverCredentialsConfigured?: boolean;
      clock?: ClockPort;
      sqlitePath?: string | null;
    } = {},
  ) {
    this.server_credentials_configured = options.serverCredentialsConfigured ?? false;
    this.clock = options.clock ?? new SystemClock();
    this.scheduler = new PersistentCronScheduler({
      sqlitePath: options.sqlitePath ?? ":memory:",
      serverCredentialsConfigured: this.server_credentials_configured,
    });
  }

  public close(): void {
    this.scheduler.close();
  }

  public [Symbol.dispose](): void {
    this.close();
  }

  public get last_fired_at(): Record<string, number> {
    return Object.fromEntries(this.lastFiredMap.entries());
  }

  public evaluateJob(options: {
    jobId: string;
    tier: PermissionTier;
    dryRun?: boolean;
    nowUtc?: Date;
    payload?: Record<string, unknown>;
  }): Record<string, unknown> {
    const dryRun = options.dryRun ?? true;
    if (
      options.tier === PermissionTier.L2_HIGH_RISK_WRITE ||
      options.tier === PermissionTier.L3_FORBIDDEN
    ) {
      throw new PolicyDeniedError(
        `Unattended cron job '${options.jobId}' cannot execute ${options.tier} mutations.`,
        { ruleId: "CRON_L2_FORBIDDEN" },
      );
    }
    if (!dryRun && !this.server_credentials_configured) {
      throw new PolicyDeniedError(
        `Cron job '${options.jobId}' requested dryRun=false without verified server credentials.`,
        { ruleId: "CRON_MISSING_SERVER_CREDS" },
      );
    }
    this.scheduler.setServerCredentialsConfigured(this.server_credentials_configured);
    let res: Record<string, unknown>;
    try {
      res = this.scheduler.enqueueDueJob({
        jobId: options.jobId,
        tier: options.tier,
        dryRun,
        nowUtc: options.nowUtc ?? this.clock.nowUtc(),
        payload: options.payload,
      });
    } catch (err) {
      if (err instanceof CronDualGuardError) {
        throw new PolicyDeniedError(err.message, { ruleId: "CRON_DUAL_GUARD_DENY" });
      }
      throw err;
    }
    if (res["enqueued"]) {
      if (!this.lastFiredMap.has(options.jobId) && this.lastFiredMap.size >= this.maxTrackedJobs) {
        const oldest = this.lastFiredMap.keys().next().value;
        if (oldest !== undefined) this.lastFiredMap.delete(oldest);
      }
      this.lastFiredMap.set(options.jobId, this.clock.monotonicSeconds());
    }
    return {
      ...res,
      executed_real_send: Boolean(res["enqueued"]) && !dryRun,
    };
  }

  public tryDeliverWhenIdle(options: {
    idleLock: NonBlockingIdleLock;
    handler: (item: Record<string, unknown>) => void;
    maxItems?: number;
  }): Record<string, unknown> {
    return this.scheduler.tryDeliverWhenIdle(options);
  }
}

export type StreamMessageHandlerFn = (msg: StreamMessage) => Promise<unknown> | unknown;

export interface WorkerBatchReport {
  readonly processed: number;
  readonly acked: number;
  readonly retried: number;
  readonly dead_lettered: number;
  readonly claimed_stale: number;
}

export class StreamEventWorker {
  public readonly queue: DurableStreamQueue;
  private readonly handler: StreamMessageHandlerFn;
  public readonly reclaim_idle_ms: number;

  public constructor(options: {
    queue: DurableStreamQueue;
    handler: StreamMessageHandlerFn;
    reclaimIdleMs?: number;
  }) {
    this.queue = options.queue;
    this.handler = options.handler;
    this.reclaim_idle_ms = Math.max(100, Math.trunc(options.reclaimIdleMs ?? 30_000));
  }

  public async processOnce(
    options: { batchSize?: number; blockMs?: number; reclaimStale?: boolean } = {},
  ): Promise<WorkerBatchReport> {
    const batchSize = Math.max(1, Math.trunc(options.batchSize ?? 10));
    const blockMs = Math.max(1, Math.trunc(options.blockMs ?? 10));
    const claimed = options.reclaimStale
      ? await this.queue.claimStaleAsync({ minIdleMs: this.reclaim_idle_ms, count: batchSize })
      : [];
    const fresh = await this.queue.readGroupAsync({ count: batchSize, blockMs });
    const allMsgs = [...claimed, ...fresh];
    let acked = 0;
    let retried = 0;
    let deadLettered = 0;
    for (const msg of allMsgs) {
      try {
        await this.handler(msg);
        await this.queue.ackAsync(msg.event_id);
        acked += 1;
      } catch (err) {
        const reason = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
        const moved = await this.queue.nackAsync(msg.event_id, reason);
        if (moved) {
          deadLettered += 1;
        } else {
          retried += 1;
        }
      }
    }
    return Object.freeze({
      processed: allMsgs.length,
      acked,
      retried,
      dead_lettered: deadLettered,
      claimed_stale: claimed.length,
    });
  }
}

export enum TaskPriority {
  P0_CRITICAL = 0,
  P1_CORE = 1,
  P2_PATROL = 2,
}

export interface PrioritizedTask {
  readonly task_id: string;
  readonly priority: TaskPriority;
  readonly kind: string;
  readonly payload?: Readonly<Record<string, unknown>>;
}

export interface KpiPreemptionRule {
  readonly metric_name: string;
  readonly threshold: number;
  readonly comparator?: "gt" | "gte" | "lt" | "lte";
  readonly suspend_p2_patrols?: boolean;
}

export class PriorityPreemptionScheduler {
  private readonly rules: readonly KpiPreemptionRule[];
  private readonly maxQueueSize: number;
  private readonly queues: Record<TaskPriority, PrioritizedTask[]> = {
    [TaskPriority.P0_CRITICAL]: [],
    [TaskPriority.P1_CORE]: [],
    [TaskPriority.P2_PATROL]: [],
  };
  public p2_suspended = false;
  public active_kpi_alerts: string[] = [];
  public readonly preemption_events: Array<Record<string, unknown>> = [];

  public constructor(
    options: { kpiRules?: readonly KpiPreemptionRule[]; maxQueueSize?: number } = {},
  ) {
    this.rules = Object.freeze([...(options.kpiRules ?? [])]);
    this.maxQueueSize = Math.max(16, Math.trunc(options.maxQueueSize ?? 10_000));
  }

  public evaluateKpis(metrics: Readonly<Record<string, number>>): string[] {
    const alerts: string[] = [];
    let shouldSuspend = false;
    for (const rule of this.rules) {
      if (!(rule.metric_name in metrics)) continue;
      const val = Number(metrics[rule.metric_name]);
      const cmp = rule.comparator ?? "gt";
      const breached =
        (cmp === "gt" && val > rule.threshold) ||
        (cmp === "gte" && val >= rule.threshold) ||
        (cmp === "lt" && val < rule.threshold) ||
        (cmp === "lte" && val <= rule.threshold);
      if (breached) {
        alerts.push(`${rule.metric_name}=${val}(${cmp} ${rule.threshold})`);
        if (rule.suspend_p2_patrols !== false) {
          shouldSuspend = true;
        }
      }
    }
    this.active_kpi_alerts = alerts;
    this.p2_suspended = shouldSuspend;
    if (shouldSuspend) {
      this.preemption_events.push({
        action: "suspend_p2_patrols",
        alerts: [...alerts],
        p2_deferred: this.queues[TaskPriority.P2_PATROL].length,
      });
    }
    return alerts;
  }

  public enqueue(task: PrioritizedTask): void {
    const total =
      this.queues[TaskPriority.P0_CRITICAL].length +
      this.queues[TaskPriority.P1_CORE].length +
      this.queues[TaskPriority.P2_PATROL].length;
    if (total >= this.maxQueueSize) {
      if (this.queues[TaskPriority.P2_PATROL].length > 0) {
        const dropped = this.queues[TaskPriority.P2_PATROL].shift()!;
        this.preemption_events.push({
          action: "shed_p2_under_pressure",
          dropped_task_id: dropped.task_id,
        });
      } else {
        throw new PolicyDeniedError(
          `PriorityPreemptionScheduler queue cap (${this.maxQueueSize}) reached.`,
          { ruleId: "SCHEDULER_QUEUE_FULL" },
        );
      }
    }
    this.queues[task.priority].push(task);
  }

  public dequeueNext(): PrioritizedTask | null {
    if (this.queues[TaskPriority.P0_CRITICAL].length > 0) {
      return this.queues[TaskPriority.P0_CRITICAL].shift() ?? null;
    }
    if (this.queues[TaskPriority.P1_CORE].length > 0) {
      return this.queues[TaskPriority.P1_CORE].shift() ?? null;
    }
    if (!this.p2_suspended && this.queues[TaskPriority.P2_PATROL].length > 0) {
      return this.queues[TaskPriority.P2_PATROL].shift() ?? null;
    }
    return null;
  }

  public pendingCounts(): { P0: number; P1: number; P2: number } {
    return {
      P0: this.queues[TaskPriority.P0_CRITICAL].length,
      P1: this.queues[TaskPriority.P1_CORE].length,
      P2: this.queues[TaskPriority.P2_PATROL].length,
    };
  }
}

export type LaneKind = "sync_realtime" | "async_batch";

export interface LaneRoutingDecision {
  readonly lane: LaneKind;
  readonly is_batch: boolean;
  readonly reason: string;
  readonly estimated_discount_pct: number;
}

export class SyncAsyncLaneRouter {
  public static readonly DEFAULT_BATCH_TASK_TYPES: ReadonlySet<string> = new Set([
    "qa_scoring",
    "offline_eval",
    "batch_tagging",
    "security_audit",
    "nightly_digest",
    "backfill",
  ]);

  public readonly batch_task_types: ReadonlySet<string>;
  public readonly batch_sla_threshold_seconds: number;
  public readonly batch_queue: Array<Record<string, unknown>> = [];

  public constructor(
    options: { batchTaskTypes?: Iterable<string> | null; batchSlaThresholdSeconds?: number } = {},
  ) {
    this.batch_task_types =
      options.batchTaskTypes != null
        ? new Set(Array.from(options.batchTaskTypes, (t) => t.trim().toLowerCase()))
        : SyncAsyncLaneRouter.DEFAULT_BATCH_TASK_TYPES;
    this.batch_sla_threshold_seconds = Math.max(10.0, options.batchSlaThresholdSeconds ?? 300.0);
  }

  public classify(options: {
    taskType: string;
    interactive?: boolean;
    slaSeconds?: number | null;
  }): LaneRoutingDecision {
    const norm = options.taskType.trim().toLowerCase();
    const interactive = options.interactive ?? true;
    const sla = options.slaSeconds ?? null;
    if (
      interactive &&
      !this.batch_task_types.has(norm) &&
      (sla === null || sla < this.batch_sla_threshold_seconds)
    ) {
      return Object.freeze({
        lane: "sync_realtime",
        is_batch: false,
        reason: `Interactive real-time task '${norm}' stays on sync hot path.`,
        estimated_discount_pct: 0,
      });
    }
    if (this.batch_task_types.has(norm)) {
      return Object.freeze({
        lane: "async_batch",
        is_batch: true,
        reason: `Offline task '${norm}' peeled off to async Batch API lane (~50% cost savings).`,
        estimated_discount_pct: 50,
      });
    }
    if (sla !== null && sla >= this.batch_sla_threshold_seconds) {
      return Object.freeze({
        lane: "async_batch",
        is_batch: true,
        reason: `Relaxed SLA (${Math.round(sla)}s >= ${Math.round(this.batch_sla_threshold_seconds)}s) routed to Batch API lane.`,
        estimated_discount_pct: 50,
      });
    }
    return Object.freeze({
      lane: interactive ? "sync_realtime" : "async_batch",
      is_batch: !interactive,
      reason: interactive
        ? "Default sync realtime lane."
        : "Non-interactive background workload routed to async Batch API.",
      estimated_discount_pct: interactive ? 0 : 50,
    });
  }

  public enqueueIfBatch(options: {
    jobId: string;
    taskType: string;
    payload: Record<string, unknown>;
    interactive?: boolean;
    slaSeconds?: number | null;
  }): LaneRoutingDecision {
    const dec = this.classify({
      taskType: options.taskType,
      interactive: options.interactive ?? false,
      slaSeconds: options.slaSeconds,
    });
    if (dec.is_batch) {
      this.batch_queue.push({
        job_id: options.jobId,
        task_type: options.taskType,
        is_batch: true,
        payload: { ...options.payload },
      });
    }
    return dec;
  }

  public drainBatchJobs(maxItems = 100): Array<Record<string, unknown>> {
    const n = Math.max(1, Math.trunc(maxItems));
    return this.batch_queue.splice(0, n);
  }
}
