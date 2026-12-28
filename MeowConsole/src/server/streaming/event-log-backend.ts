/**
 * Pluggable Distributed EventLogBackend Contract & Redis Streams Adapter (Stage 1 Multi-Replica Scaling).
 *
 * Breaks the single-replica SQLite/in-memory lock-in (`replicas: 1`) by defining a clean
 * `EventLogBackend` interface plus a zero-dependency `RedisStreamEventLogBackend` adapter
 * (`XADD` + `XRANGE` + optional Pub/Sub fan-out) matching `MeowFlow`'s `RedisEventStreamClientLike`.
 */

import type { CanonicalStreamEvent } from "@/shared/protocol";

export interface EventLogBackend {
  readonly kind: string;
  append(event: CanonicalStreamEvent): void | Promise<void>;
  replayAfter(runId: string, afterSeq: number): Promise<CanonicalStreamEvent[]>;
  deleteRun?(runId: string): void | Promise<void>;
  subscribe?(runId: string, listener: (event: CanonicalStreamEvent) => void): () => void;
}

/** Minimal Redis Streams / PubSub interface compatible with `ioredis` & `node-redis`. */
export interface RedisStreamClientLike {
  xadd(
    key: string,
    id: string,
    ...args: string[]
  ): Promise<unknown>;
  xrange(
    key: string,
    start: string,
    end: string,
  ): Promise<Array<[string, string[] | Record<string, string>]>>;
  del?(key: string): Promise<unknown>;
  publish?(channel: string, message: string): Promise<unknown>;
}

/**
 * Multi-replica Redis Streams EventLogBackend:
 * - Writes every canonical frame via `XADD <prefix>:<runId> * seq <n> event_json <json>`
 * - Replays cross-replica frames after `afterSeq` sorted & deduplicated by monotonic `seq`
 * - Optionally fans out live frames over Redis Pub/Sub channel `<prefix>:pub:<runId>`
 */
export class RedisStreamEventLogBackend implements EventLogBackend {
  public readonly kind = "redis_streams";
  private readonly prefix: string;
  private readonly localListeners = new Map<string, Set<(event: CanonicalStreamEvent) => void>>();

  constructor(
    private readonly redis: RedisStreamClientLike,
    prefix = "meowconsole:run_events",
  ) {
    this.prefix = prefix.replace(/:+$/, "");
  }

  streamKey(runId: string): string {
    return `${this.prefix}:${runId}`;
  }

  channelKey(runId: string): string {
    return `${this.prefix}:pub:${runId}`;
  }

  async append(event: CanonicalStreamEvent): Promise<void> {
    const serialized = JSON.stringify(event);
    await this.redis.xadd(
      this.streamKey(event.runId),
      "*",
      "seq",
      String(event.seq),
      "type",
      event.type,
      "event_json",
      serialized,
    );
    if (this.redis.publish) {
      await this.redis.publish(this.channelKey(event.runId), serialized);
    }
    const subs = this.localListeners.get(event.runId);
    if (subs) {
      for (const fn of subs) {
        fn(event);
      }
    }
  }

  async replayAfter(runId: string, afterSeq: number): Promise<CanonicalStreamEvent[]> {
    const entries = await this.redis.xrange(this.streamKey(runId), "-", "+");
    const bySeq = new Map<number, CanonicalStreamEvent>();
    for (const entry of entries ?? []) {
      const fields = entry[1];
      let rawJson = "";
      if (Array.isArray(fields)) {
        for (let i = 0; i + 1 < fields.length; i += 2) {
          if (fields[i] === "event_json") {
            rawJson = fields[i + 1] ?? "";
            break;
          }
        }
      } else if (fields && typeof fields === "object") {
        rawJson = fields.event_json ?? "";
      }
      if (!rawJson) continue;
      try {
        const parsed = JSON.parse(rawJson) as CanonicalStreamEvent;
        if (typeof parsed.seq === "number" && parsed.seq > afterSeq) {
          bySeq.set(parsed.seq, parsed);
        }
      } catch {
        // Ignore malformed entry cleanly
      }
    }
    return Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
  }

  async deleteRun(runId: string): Promise<void> {
    if (this.redis.del) {
      await this.redis.del(this.streamKey(runId));
    }
  }

  subscribe(runId: string, listener: (event: CanonicalStreamEvent) => void): () => void {
    let set = this.localListeners.get(runId);
    if (!set) {
      set = new Set();
      this.localListeners.set(runId, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
      if (set && set.size === 0) {
        this.localListeners.delete(runId);
      }
    };
  }
}
