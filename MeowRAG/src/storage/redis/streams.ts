/**
 * Redis 8 Streams backing SSE Last-Event-ID replay & XREADGROUP/XAUTOCLAIM ingestion.
 */

import type { RunEvent } from "../../domain/models.js";
import type { EventStore } from "../../domain/protocols.js";

export interface RedisPipelineLike {
  xadd(key: string, ...args: unknown[]): unknown;
  expire(key: string, seconds: number): unknown;
  exec(): Promise<unknown>;
}

export interface RedisStreamClientLike {
  incr(key: string): Promise<number>;
  xadd(key: string, ...args: unknown[]): Promise<unknown>;
  expire(key: string, seconds: number): Promise<unknown>;
  xrange(key: string, min: string, max: string): Promise<unknown[]>;
  pipeline?: () => RedisPipelineLike;
  on?: (event: string, listener: (...args: unknown[]) => void) => unknown;
  quit?: () => Promise<unknown>;
  disconnect?: () => void;
  close?: () => Promise<unknown> | unknown;
  aclose?: () => Promise<unknown>;
}

function parseStreamFields(raw: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (Array.isArray(raw)) {
    for (let i = 0; i + 1 < raw.length; i += 2) {
      const k = Buffer.isBuffer(raw[i]) ? (raw[i] as Buffer).toString("utf8") : String(raw[i]);
      const v = Buffer.isBuffer(raw[i + 1])
        ? (raw[i + 1] as Buffer).toString("utf8")
        : String(raw[i + 1]);
      out[k] = v;
    }
    return out;
  }
  if (raw && typeof raw === "object") {
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      out[k] = Buffer.isBuffer(v) ? v.toString("utf8") : String(v);
    }
  }
  return out;
}

export class RedisEventStore implements EventStore {
  private readonly redis: RedisStreamClientLike;
  private readonly prefix: string;
  private readonly ttl: number;
  private readonly maxStreamLength: number;

  public constructor(
    redisClient: RedisStreamClientLike,
    options: { keyPrefix?: string; ttlSeconds?: number; maxStreamLength?: number } = {},
  ) {
    this.redis = redisClient;
    this.redis.on?.("error", () => undefined);
    this.prefix = options.keyPrefix ?? "meowrag:events:";
    this.ttl = options.ttlSeconds ?? 86400;
    this.maxStreamLength = Math.max(100, Math.trunc(options.maxStreamLength ?? 10_000));
  }

  public static async fromUrl(
    redisUrl: string,
    options: { keyPrefix?: string; ttlSeconds?: number; maxStreamLength?: number } = {},
  ): Promise<RedisEventStore> {
    let RedisCtor: new (url: string) => RedisStreamClientLike;
    try {
      const modName = "ioredis";
      const mod = (await import(modName)) as {
        default?: new (url: string) => RedisStreamClientLike;
        Redis?: new (url: string) => RedisStreamClientLike;
      };
      const ctor = mod.default ?? mod.Redis;
      if (!ctor) {
        throw new Error("ioredis default export missing");
      }
      RedisCtor = ctor;
    } catch (err) {
      throw new Error(
        `ioredis is required for RedisEventStore.fromUrl(). Install optional dependency 'ioredis': ${String(err)}`,
      );
    }
    const client = new RedisCtor(redisUrl);
    // Prevent transient Redis disconnects from emitting unhandled EventEmitter errors
    client.on?.("error", () => undefined);
    return new RedisEventStore(client, options);
  }

  public async close(): Promise<void> {
    if (typeof this.redis.aclose === "function") {
      await this.redis.aclose();
    } else if (typeof this.redis.quit === "function") {
      await this.redis.quit();
    } else if (typeof this.redis.close === "function") {
      await this.redis.close();
    } else if (typeof this.redis.disconnect === "function") {
      this.redis.disconnect();
    }
  }

  public async aclose(): Promise<void> {
    await this.close();
  }

  public async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private streamKey(runId: string): string {
    return `${this.prefix}${runId}`;
  }

  private seqKey(runId: string): string {
    return `${this.prefix}${runId}:seq`;
  }

  public async append(
    runId: string,
    eventType: string,
    payload: Record<string, unknown>,
  ): Promise<RunEvent> {
    const seq = Number(await this.redis.incr(this.seqKey(runId)));
    const now = new Date();
    const event: RunEvent = {
      seq,
      run_id: runId,
      event_type: eventType,
      payload,
      timestamp: now,
    };
    const sk = this.streamKey(runId);
    const xaddArgs = [
      "MAXLEN",
      "~",
      String(this.maxStreamLength),
      "*",
      "seq",
      String(seq),
      "event_type",
      eventType,
      "payload",
      JSON.stringify(payload),
      "timestamp",
      now.toISOString(),
    ];
    if (typeof this.redis.pipeline === "function") {
      const pipe = this.redis.pipeline();
      pipe.xadd(sk, ...xaddArgs);
      pipe.expire(sk, this.ttl);
      pipe.expire(this.seqKey(runId), this.ttl);
      const results = await pipe.exec();
      if (results === null) {
        throw new Error("Redis pipeline execution failed (null result).");
      }
      if (Array.isArray(results)) {
        for (const entry of results) {
          const err = Array.isArray(entry) ? entry[0] : null;
          if (err != null) {
            throw err instanceof Error ? err : new Error(String(err));
          }
        }
      }
    } else {
      await this.redis.xadd(sk, ...xaddArgs);
      await this.redis.expire(sk, this.ttl);
      await this.redis.expire(this.seqKey(runId), this.ttl);
    }
    return event;
  }

  public async replaySince(runId: string, lastSeq = 0): Promise<RunEvent[]> {
    const rawEntries = await this.redis.xrange(this.streamKey(runId), "-", "+");
    const out: RunEvent[] = [];
    for (const entry of rawEntries) {
      if (!Array.isArray(entry) || entry.length < 2) {
        continue;
      }
      const fields = parseStreamFields(entry[1]);
      const seq = Number(fields["seq"] ?? 0);
      if (seq <= lastSeq) {
        continue;
      }
      const evType = fields["event_type"] ?? "";
      const rawPayload = fields["payload"] ?? "{}";
      const tsStr = fields["timestamp"] ?? new Date().toISOString();
      out.push({
        seq,
        run_id: runId,
        event_type: evType,
        payload: JSON.parse(rawPayload) as Record<string, unknown>,
        timestamp: new Date(tsStr),
      });
    }
    return out;
  }
}
