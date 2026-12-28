/**
 * Pluggable RunEventLogStore (In-Memory / SQLite WAL / optional Redis Streams) & multi-mode SSE filter.
 */

import type { DatabaseSync } from "node:sqlite";

import { type RunEvent, createRunEvent } from "../domain/models.js";

export const VALID_STREAM_MODES: ReadonlySet<string> = new Set([
  "all",
  "events",
  "updates",
  "messages",
  "custom",
]);

const UPDATES_EVENTS = new Set([
  "run_started",
  "node_started",
  "node_completed",
  "plan_updated",
  "approval_required",
  "interrupt_required",
  "approval_edit_verified",
  "async_task_card",
  "completed",
  "aborted",
  "failed",
]);

const MESSAGES_EVENTS = new Set(["token_delta", "completed", "aborted", "failed"]);

const CUSTOM_EVENTS = new Set([
  "tool_call",
  "ui_card",
  "async_task_card",
  "plan_updated",
  "approval_required",
  "interrupt_required",
  "approval_edit_verified",
  "steer_accepted",
  "completed",
  "aborted",
  "failed",
]);

export function parseStreamModes(
  raw: string | readonly string[] | null | undefined,
): ReadonlySet<string> {
  if (raw == null) return new Set(["all"]);
  const items: string[] = [];
  if (typeof raw === "string") {
    for (const part of raw.split(",")) {
      const clean = part.trim().toLowerCase();
      if (clean) items.push(clean);
    }
  } else {
    for (const entry of raw) {
      for (const part of String(entry).split(",")) {
        const clean = part.trim().toLowerCase();
        if (clean) items.push(clean);
      }
    }
  }
  if (items.length === 0 || items.includes("all") || items.includes("events")) {
    return new Set(["all"]);
  }
  const modes = new Set(items.filter((m) => VALID_STREAM_MODES.has(m)));
  return modes.size > 0 ? modes : new Set(["all"]);
}

export function eventMatchesStreamModes(
  eventType: string,
  modes: ReadonlySet<string>,
): boolean {
  if (modes.size === 0 || modes.has("all") || modes.has("events")) return true;
  if (modes.has("updates") && UPDATES_EVENTS.has(eventType)) return true;
  if (modes.has("messages") && MESSAGES_EVENTS.has(eventType)) return true;
  if (
    modes.has("custom") &&
    (CUSTOM_EVENTS.has(eventType) ||
      (eventType !== "node_started" &&
        eventType !== "node_completed" &&
        eventType !== "token_delta"))
  ) {
    return true;
  }
  return false;
}

export interface RedisEventStreamClientLike {
  xadd(stream: string, id: string, ...args: string[]): Promise<unknown>;
  xrange(stream: string, min: string, max: string): Promise<unknown>;
}

export type RunEventListener = (evt: RunEvent | null) => void;

export class RunEventLogStore {
  private db: DatabaseSync | null;
  public readonly redis_client: RedisEventStreamClientLike | null;
  private readonly streamPrefix: string;
  private readonly maxEventsPerRun: number;
  private readonly maxRuns: number;
  public readonly events = new Map<string, RunEvent[]>();
  private readonly subscribers = new Map<string, Set<RunEventListener>>();

  public constructor(
    options: {
      db?: DatabaseSync | null;
      redisClient?: RedisEventStreamClientLike | null;
      streamPrefix?: string;
      maxEventsPerRun?: number;
      maxRuns?: number;
    } = {},
  ) {
    this.db = options.db ?? null;
    this.redis_client = options.redisClient ?? null;
    this.streamPrefix = (options.streamPrefix ?? "meowflow:run_events").replace(/:+$/, "");
    this.maxEventsPerRun = Math.max(64, Math.trunc(options.maxEventsPerRun ?? 20_000));
    this.maxRuns = Math.max(64, Math.trunc(options.maxRuns ?? 10_000));
  }

  public attachSqlite(db: DatabaseSync): void {
    this.db = db;
  }

  public loadFromSqlite(): void {
    if (!this.db) return;
    const evRows = this.db
      .prepare("SELECT run_id, payload FROM svc_run_events ORDER BY run_id, seq ASC")
      .all() as Array<{ run_id: string; payload: string }>;
    for (const row of evRows) {
      const ev = createRunEvent(
        JSON.parse(String(row.payload)) as Parameters<typeof createRunEvent>[0],
      );
      const rid = String(row.run_id);
      let bucket = this.events.get(rid);
      if (!bucket) {
        bucket = [];
        this.events.set(rid, bucket);
      }
      bucket.push(ev);
    }
  }

  public streamKey(runId: string): string {
    return `${this.streamPrefix}:${runId}`;
  }

  public nextSeq(runId: string): number {
    const bucket = this.events.get(runId);
    if (!bucket || bucket.length === 0) return 1;
    return bucket[bucket.length - 1]!.seq + 1;
  }

  public append(evt: RunEvent): RunEvent {
    let bucket = this.events.get(evt.run_id);
    if (!bucket) {
      if (this.events.size >= this.maxRuns) {
        const oldest = this.events.keys().next().value;
        if (oldest !== undefined) this.events.delete(oldest);
      }
      bucket = [];
      this.events.set(evt.run_id, bucket);
    }
    if (bucket.length >= this.maxEventsPerRun) {
      bucket.splice(0, bucket.length - this.maxEventsPerRun + 1);
    }
    bucket.push(evt);
    if (this.db) {
      this.db
        .prepare("INSERT OR REPLACE INTO svc_run_events(run_id, seq, payload) VALUES (?, ?, ?)")
        .run(evt.run_id, evt.seq, JSON.stringify(evt));
    }
    if (this.redis_client !== null) {
      void this.redis_client
        .xadd(
          this.streamKey(evt.run_id),
          "*",
          "seq",
          String(evt.seq),
          "event_type",
          evt.event_type,
          "payload_json",
          JSON.stringify(evt),
        )
        .catch(() => {});
    }
    const subs = this.subscribers.get(evt.run_id);
    if (subs) {
      for (const listener of [...subs]) {
        try {
          listener(evt);
          if (
            evt.event_type === "completed" ||
            evt.event_type === "aborted" ||
            evt.event_type === "failed"
          ) {
            listener(null);
          }
        } catch {
          // isolate listener errors
        }
      }
    }
    return evt;
  }

  public getAfter(runId: string, lastEventId = 0): RunEvent[] {
    return (this.events.get(runId) ?? [])
      .filter((e) => e.seq > lastEventId)
      .map((e) => createRunEvent({ ...e, payload: { ...e.payload } }));
  }

  public async agetAfter(runId: string, lastEventId = 0): Promise<RunEvent[]> {
    const local = this.getAfter(runId, lastEventId);
    if (this.redis_client === null) return local;
    const rawEntries = (await this.redis_client.xrange(
      this.streamKey(runId),
      "-",
      "+",
    )) as Array<[string, string[] | Record<string, unknown>]> | null;
    const bySeq = new Map<number, RunEvent>();
    for (const ev of local) bySeq.set(ev.seq, ev);
    if (Array.isArray(rawEntries)) {
      for (const entry of rawEntries) {
        const fields = Array.isArray(entry) ? entry[1] : entry;
        let payloadJson = "";
        if (Array.isArray(fields)) {
          for (let i = 0; i + 1 < fields.length; i += 2) {
            if (fields[i] === "payload_json") payloadJson = String(fields[i + 1]);
          }
        } else if (fields && typeof fields === "object") {
          payloadJson = String((fields as Record<string, unknown>)["payload_json"] ?? "");
        }
        if (payloadJson) {
          const ev = createRunEvent(
            JSON.parse(payloadJson) as Parameters<typeof createRunEvent>[0],
          );
          if (ev.seq > lastEventId) bySeq.set(ev.seq, ev);
        }
      }
    }
    return [...bySeq.keys()]
      .sort((a, b) => a - b)
      .map((s) => bySeq.get(s)!);
  }

  public subscribe(runId: string, listener: RunEventListener): () => void {
    let subs = this.subscribers.get(runId);
    if (!subs) {
      subs = new Set();
      this.subscribers.set(runId, subs);
    }
    subs.add(listener);
    return () => {
      const s = this.subscribers.get(runId);
      if (s) {
        s.delete(listener);
        if (s.size === 0) this.subscribers.delete(runId);
      }
    };
  }

  public closeSubscribers(runId: string): void {
    const subs = this.subscribers.get(runId);
    if (!subs) return;
    for (const listener of [...subs]) {
      try {
        listener(null);
      } catch {
        // ignore
      }
    }
  }
}
