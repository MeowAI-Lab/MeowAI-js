/**
 * M3 Shared Foundation: PromptCachePolicyManager (byte-level prefix diff), ArtifactOffloader (disk + TTL),
 * ExactContentHashCache, RequestCoalescer, HysteresisCompactionController & BFS tool-pair closure.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export function computeRealContextWatermark(params: {
  inputTokens: number;
  cacheReadTokens?: number;
  cacheWriteTokens?: number;
  iterations?: number;
}): number {
  const base =
    Math.max(0, params.inputTokens) +
    Math.max(0, params.cacheReadTokens ?? 0) +
    Math.max(0, params.cacheWriteTokens ?? 0);
  return base * Math.max(1, params.iterations ?? 1);
}

export interface CacheTurnAudit {
  readonly prefix_sha256: string;
  readonly prefix_broke: boolean;
  readonly hit_ratio: number | null;
  readonly alert: string | null;
}

export class PromptCachePolicyManager {
  public readonly dropThreshold: number;
  public cacheOff = false;
  private lastPrefixHash: string | null = null;
  private lastHitRatio: number | null = null;
  public prefixBreaks = 0;

  public constructor(options: { dropThreshold?: number } = {}) {
    this.dropThreshold = options.dropThreshold ?? 0.2;
  }

  public checkPrefixBytes(serializedPrefix: string): CacheTurnAudit {
    const digest = crypto.createHash("sha256").update(serializedPrefix, "utf8").digest("hex");
    let broke = false;
    let alert: string | null = null;
    if (this.lastPrefixHash !== null && this.lastPrefixHash !== digest) {
      broke = true;
      this.prefixBreaks += 1;
      alert = `PROMPT_CACHE_PREFIX_MUTATED:${this.lastPrefixHash.slice(0, 10)}->${digest.slice(0, 10)}`;
    }
    this.lastPrefixHash = digest;
    return { prefix_sha256: digest, prefix_broke: broke, hit_ratio: this.lastHitRatio, alert };
  }

  public recordHitRatio(ratio: number): string | null {
    let alert: string | null = null;
    if (this.lastHitRatio !== null && this.lastHitRatio - ratio >= this.dropThreshold) {
      alert = `PROMPT_CACHE_HIT_DROP:${this.lastHitRatio.toFixed(3)}->${ratio.toFixed(3)}`;
    }
    this.lastHitRatio = ratio;
    return alert;
  }
}

export interface OffloadedArtifact {
  readonly sha256: string;
  readonly path: string;
  readonly total_chars: number;
  readonly preview: string;
}

export class ArtifactOffloader {
  public readonly baseDir: string;
  public readonly charThreshold: number;
  public readonly ttlSeconds: number;

  public constructor(
    baseDir: string,
    options: { charThreshold?: number; ttlSeconds?: number } = {},
  ) {
    this.baseDir = path.resolve(baseDir);
    this.charThreshold = Math.max(64, options.charThreshold ?? 30_000);
    this.ttlSeconds = Math.max(1, options.ttlSeconds ?? 3600);
  }

  public offloadIfOversized(
    content: string,
    options: { prefix?: string; previewChars?: number } = {},
  ): [string, OffloadedArtifact | null] {
    if (content.length <= this.charThreshold) {
      return [content, null];
    }
    fs.mkdirSync(this.baseDir, { recursive: true, mode: 0o700 });
    const digest = crypto.createHash("sha256").update(content, "utf8").digest("hex");
    const fname = `${options.prefix ?? "artifact"}_${digest.slice(0, 16)}.txt`;
    const filePath = path.join(this.baseDir, fname);
    fs.writeFileSync(filePath, content, { encoding: "utf8", mode: 0o600 });
    const preview = content.slice(0, Math.max(32, options.previewChars ?? 1000));
    const art: OffloadedArtifact = {
      sha256: digest,
      path: filePath,
      total_chars: content.length,
      preview,
    };
    return [
      `<persisted-output sha256="${digest}" chars="${content.length}" path="${filePath}">${preview}</persisted-output>`,
      art,
    ];
  }

  public sweepExpired(options: { nowEpochSeconds?: number } = {}): number {
    if (!fs.existsSync(this.baseDir)) return 0;
    const now = options.nowEpochSeconds ?? Date.now() / 1000;
    let removed = 0;
    for (const entry of fs.readdirSync(this.baseDir)) {
      const full = path.join(this.baseDir, entry);
      try {
        const st = fs.statSync(full);
        if (st.isFile() && now - st.mtimeMs / 1000 >= this.ttlSeconds) {
          fs.unlinkSync(full);
          removed += 1;
        }
      } catch {
        // ignore concurrent deletion
      }
    }
    return removed;
  }
}

export class ExactContentHashCache<T = unknown> {
  public readonly maxEntries: number;
  public readonly ttlSeconds: number;
  private readonly clock: () => number;
  private readonly entries = new Map<string, { value: T; expiresAt: number }>();
  public hits = 0;
  public misses = 0;

  public constructor(options: {
    maxEntries?: number;
    ttlSeconds?: number;
    clock?: () => number;
  } = {}) {
    this.maxEntries = Math.max(16, options.maxEntries ?? 4096);
    this.ttlSeconds = Math.max(1, options.ttlSeconds ?? 300);
    this.clock = options.clock ?? (() => Date.now() / 1000);
  }

  public static hashKey(parts: unknown): string {
    return crypto.createHash("sha256").update(JSON.stringify(parts), "utf8").digest("hex");
  }

  public get(key: string): T | undefined {
    const entry = this.entries.get(key);
    if (!entry || this.clock() >= entry.expiresAt) {
      if (entry) this.entries.delete(key);
      this.misses += 1;
      return undefined;
    }
    this.hits += 1;
    return entry.value;
  }

  public set(key: string, value: T): void {
    if (this.entries.size >= this.maxEntries && !this.entries.has(key)) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
    this.entries.set(key, { value, expiresAt: this.clock() + this.ttlSeconds });
  }
}

export class RequestCoalescer<T = unknown> {
  private readonly inflight = new Map<string, Promise<T>>();

  public async coalesce(key: string, fn: () => Promise<T>): Promise<T> {
    const existing = this.inflight.get(key);
    if (existing) return existing;
    const p = fn().finally(() => {
      this.inflight.delete(key);
    });
    this.inflight.set(key, p);
    return p;
  }
}

export interface CompactableMessage {
  readonly message_id?: string;
  readonly role: string;
  readonly content: string;
  readonly pinned?: boolean;
  readonly tool_calls?: ReadonlyArray<{ call_id?: string; id?: string }>;
  readonly tool_call_id?: string | null;
  readonly tool_result?: { call_id?: string } | null;
}

export function truncateToLastCompaction<M extends CompactableMessage>(messages: readonly M[]): M[] {
  let lastIdx = -1;
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    if ((messages[i]?.message_id ?? "").startsWith("compact_summary_")) {
      lastIdx = i;
      break;
    }
  }
  if (lastIdx < 0) return [...messages];
  const prefix = messages
    .slice(0, lastIdx)
    .filter((m) => m.role === "system" || m.role === "developer" || Boolean(m.pinned));
  return [...prefix, ...messages.slice(lastIdx)];
}

export function projectToolPairClosure<M extends CompactableMessage>(
  messages: readonly M[],
  options: { targetCount: number },
): M[] {
  const n = messages.length;
  if (n <= options.targetCount) return [...messages];

  const byCall = new Map<string, number[]>();
  for (let i = 0; i < n; i += 1) {
    const msg = messages[i]!;
    for (const tc of msg.tool_calls ?? []) {
      const cid = tc.call_id ?? tc.id;
      if (cid) {
        const list = byCall.get(cid) ?? [];
        list.push(i);
        byCall.set(cid, list);
      }
    }
    const rid = msg.tool_call_id ?? msg.tool_result?.call_id ?? null;
    if (rid) {
      const list = byCall.get(rid) ?? [];
      list.push(i);
      byCall.set(rid, list);
    }
  }

  const adj: Array<Set<number>> = Array.from({ length: n }, () => new Set<number>());
  for (const idxs of byCall.values()) {
    for (const a of idxs) {
      for (const b of idxs) {
        if (a !== b) adj[a]!.add(b);
      }
    }
  }

  const visited = new Set<number>();
  const comps: number[][] = [];
  for (let i = 0; i < n; i += 1) {
    if (visited.has(i)) continue;
    const q = [i];
    const comp: number[] = [];
    visited.add(i);
    while (q.length > 0) {
      const cur = q.shift()!;
      comp.push(cur);
      for (const nb of [...adj[cur]!].sort((a, b) => a - b)) {
        if (!visited.has(nb)) {
          visited.add(nb);
          q.push(nb);
        }
      }
    }
    comps.push(comp.sort((a, b) => a - b));
  }

  const firstUser = messages.findIndex((m) => m.role === "user");
  let lastUser = -1;
  for (let i = n - 1; i >= 0; i -= 1) {
    if (messages[i]!.role === "user") {
      lastUser = i;
      break;
    }
  }
  const protectedIdx = new Set<number>();
  for (let i = 0; i < n; i += 1) {
    const m = messages[i]!;
    if (m.role === "system" || m.role === "developer" || m.pinned) protectedIdx.add(i);
  }
  if (firstUser >= 0) protectedIdx.add(firstUser);
  if (lastUser >= 0) protectedIdx.add(lastUser);

  const keep = new Set<number>();
  const droppable: number[][] = [];
  for (const comp of comps) {
    if (comp.some((idx) => protectedIdx.has(idx))) {
      for (const idx of comp) keep.add(idx);
    } else {
      droppable.push(comp);
    }
  }
  for (let k = droppable.length - 1; k >= 0; k -= 1) {
    const comp = droppable[k]!;
    if (keep.size + comp.length <= options.targetCount || keep.size === 0) {
      for (const idx of comp) keep.add(idx);
    }
  }
  return [...keep].sort((a, b) => a - b).map((idx) => messages[idx]!);
}

export class HysteresisCompactionController {
  public readonly highWatermark: number;
  public readonly lowWatermark: number;

  public constructor(options: { highWatermark?: number; lowWatermark?: number } = {}) {
    this.highWatermark = Math.max(4, options.highWatermark ?? 50);
    this.lowWatermark = Math.max(2, Math.min(this.highWatermark - 1, options.lowWatermark ?? 30));
  }

  public compactIfNeeded<M extends CompactableMessage>(messages: readonly M[]): M[] {
    const cur = truncateToLastCompaction(messages);
    if (cur.length < this.highWatermark) return cur;
    return projectToolPairClosure(cur, { targetCount: this.lowWatermark });
  }
}
