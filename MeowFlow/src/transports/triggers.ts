/**
 * Event-driven triggers: Webhook HMAC dedup, DurableStreamQueue (+DLQ) & Always-On Cron dual guard.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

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
    this.secret = Buffer.from(options.secret, "utf8");
    this.maxAgeSeconds = Math.max(1, Math.trunc(options.maxAgeSeconds ?? 300));
    this.clock = options.clock ?? new SystemClock();
    this.requireTimestamp = options.requireTimestamp ?? false;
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

  public sign(rawBody: Uint8Array | string, options: { timestamp?: number | null } = {}): string {
    const bodyBuf =
      typeof rawBody === "string" ? Buffer.from(rawBody, "utf8") : Buffer.from(rawBody);
    const payload =
      options.timestamp == null
        ? bodyBuf
        : Buffer.concat([Buffer.from(`${Math.trunc(options.timestamp)}.`, "ascii"), bodyBuf]);
    return crypto.createHmac("sha256", this.secret).update(payload).digest("hex");
  }

  private verifyTimestampAndSignature(options: {
    rawBody: Uint8Array | string;
    signatureHex: string;
    timestamp?: number | null;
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

    const expected = this.sign(options.rawBody, { timestamp: options.timestamp });
    if (!timingSafeHexEqual(expected, options.signatureHex.trim().toLowerCase())) {
      throw new PolicyDeniedError("Webhook HMAC-SHA256 signature verification failed.", {
        ruleId: "WEBHOOK_HMAC_INVALID",
      });
    }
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
  xack(stream: string, group: string, ...ids: string[]): Promise<number>;
  quit?(): Promise<unknown>;
}

export class DurableStreamQueue {
  public readonly max_delivery_attempts: number;
  public readonly stream_key: string;
  public readonly dlq_stream_key: string;
  public readonly consumer_group: string;
  public readonly consumer_name: string;
  private readonly maxRetained: number;
  private readonly seenEventIds = new Set<string>();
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
    } = {},
  ) {
    this.max_delivery_attempts = options.maxDeliveryAttempts ?? 3;
    this.maxRetained = Math.max(64, options.maxRetained ?? 10_000);
    this.redisClient = options.redisClient ?? null;
    this.redisUrl = options.redisUrl ?? null;
    this.stream_key = options.streamKey ?? "meowflow:events";
    this.dlq_stream_key = options.dlqStreamKey ?? `${this.stream_key}:dlq`;
    this.consumer_group = options.consumerGroup ?? "meowflow_workers";
    this.consumer_name = options.consumerName ?? "worker_1";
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

  public readNext(): StreamMessage | null {
    const msg = this.pending.shift();
    if (!msg) return null;
    msg.attempts += 1;
    this.inFlight.set(msg.event_id, msg);
    return msg;
  }

  public async readNextAsync(): Promise<StreamMessage | null> {
    const localMsg = this.readNext();
    if (localMsg !== null) return localMsg;
    const redis = await this.resolveRedisClient();
    if (redis === null || typeof redis.xreadgroup !== "function") return null;
    const res = (await redis.xreadgroup(
      "GROUP",
      this.consumer_group,
      this.consumer_name,
      "COUNT",
      1,
      "STREAMS",
      this.stream_key,
      ">",
    )) as Array<[string, Array<[string, string[]]>]> | null;
    if (!Array.isArray(res) || res.length === 0) return null;
    const entries = res[0]?.[1];
    if (!Array.isArray(entries) || entries.length === 0) return null;
    const [entryId, fields] = entries[0]!;
    let eventId = entryId;
    let payload: Record<string, unknown> = {};
    for (let i = 0; i + 1 < fields.length; i += 2) {
      if (fields[i] === "event_id") eventId = fields[i + 1]!;
      if (fields[i] === "payload") {
        try {
          payload = JSON.parse(fields[i + 1]!) as Record<string, unknown>;
        } catch {
          payload = { raw: fields[i + 1]! };
        }
      }
    }
    const msg: StreamMessage = {
      event_id: eventId,
      payload,
      attempts: 1,
      redis_entry_id: entryId,
    };
    this.inFlight.set(msg.event_id, msg);
    return msg;
  }

  public ack(eventId: string): void {
    if (this.inFlight.delete(eventId)) {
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
      if (this.dlq.length >= this.maxRetained) {
        this.dlq.shift();
      }
      this.dlq.push(msg);
      return true;
    }
    this.pending.push(msg);
    return false;
  }

  public async nackAsync(eventId: string): Promise<boolean> {
    const msg = this.inFlight.get(eventId);
    const movedToDlq = this.nack(eventId);
    if (movedToDlq && msg) {
      const redis = await this.resolveRedisClient();
      if (redis !== null) {
        await redis.xadd(
          this.dlq_stream_key,
          "*",
          "event_id",
          msg.event_id,
          "attempts",
          String(msg.attempts),
          "payload",
          JSON.stringify(msg.payload),
        );
        if (msg.redis_entry_id) {
          await redis.xack(this.stream_key, this.consumer_group, msg.redis_entry_id);
        }
      }
    }
    return movedToDlq;
  }
}

export class AlwaysOnCronGuard {
  public server_credentials_configured: boolean;
  private readonly clock: ClockPort;
  private readonly lastFiredMap = new Map<string, number>();
  private readonly maxTrackedJobs = 10_000;

  public constructor(
    options: { serverCredentialsConfigured?: boolean; clock?: ClockPort } = {},
  ) {
    this.server_credentials_configured = options.serverCredentialsConfigured ?? false;
    this.clock = options.clock ?? new SystemClock();
  }

  public get last_fired_at(): Record<string, number> {
    return Object.fromEntries(this.lastFiredMap.entries());
  }

  public evaluateJob(options: {
    jobId: string;
    tier: PermissionTier;
    dryRun?: boolean;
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
    if (!this.lastFiredMap.has(options.jobId) && this.lastFiredMap.size >= this.maxTrackedJobs) {
      const oldest = this.lastFiredMap.keys().next().value;
      if (oldest !== undefined) this.lastFiredMap.delete(oldest);
    }
    this.lastFiredMap.set(options.jobId, this.clock.monotonicSeconds());
    if (dryRun) {
      return { job_id: options.jobId, executed_real_send: false, dry_run: true };
    }
    return { job_id: options.jobId, executed_real_send: true, dry_run: false };
  }
}
