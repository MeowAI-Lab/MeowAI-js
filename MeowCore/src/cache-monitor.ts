/**
 * M3 Shared Foundation: PromptCachePolicyManager (byte-level prefix diff), ArtifactOffloader (disk + TTL),
 * ExactContentHashCache, RequestCoalescer, HysteresisCompactionController & BFS tool-pair closure.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { canonicalizeJcs } from "./crypto.js";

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
  readonly first_diff_byte: number | null;
  readonly hit_ratio: number | null;
  readonly alert: string | null;
}

export class PromptCachePolicyManager {
  public readonly dropThreshold: number;
  public readonly rpmShardCount: number;
  public cacheOff = false;
  private lastPrefixBytes: Buffer | null = null;
  private lastPrefixHash: string | null = null;
  private lastHitRatio: number | null = null;
  public prefixBreaks = 0;

  public constructor(options: { dropThreshold?: number; rpmShardCount?: number } = {}) {
    this.dropThreshold = options.dropThreshold ?? 0.2;
    this.rpmShardCount = Math.max(1, options.rpmShardCount ?? 4);
  }

  public buildShardedCacheKey(options: {
    tenantId: string;
    prefixBytes: Buffer | string;
    shardSeed?: string;
  }): string {
    const raw =
      typeof options.prefixBytes === "string"
        ? Buffer.from(options.prefixBytes, "utf8")
        : options.prefixBytes;
    const digest = crypto
      .createHash("sha256")
      .update(Buffer.from(`${options.tenantId}|`, "utf8"))
      .update(raw)
      .digest("hex")
      .slice(0, 20);
    const seed = options.shardSeed ?? "";
    const shard = seed
      ? Number.parseInt(
          crypto.createHash("sha256").update(seed, "utf8").digest("hex").slice(0, 8),
          16,
        ) % this.rpmShardCount
      : 0;
    return `pck_${digest}_s${shard}`;
  }

  public checkPrefixBytes(serializedPrefix: string | Buffer): CacheTurnAudit {
    const raw =
      typeof serializedPrefix === "string"
        ? Buffer.from(serializedPrefix, "utf8")
        : serializedPrefix;
    const digest = crypto.createHash("sha256").update(raw).digest("hex");
    let broke = false;
    let firstDiffByte: number | null = null;
    let alert: string | null = null;
    if (this.lastPrefixBytes !== null && this.lastPrefixHash !== digest) {
      broke = true;
      this.prefixBreaks += 1;
      const limit = Math.min(this.lastPrefixBytes.length, raw.length);
      firstDiffByte = limit;
      for (let i = 0; i < limit; i += 1) {
        if (this.lastPrefixBytes[i] !== raw[i]) {
          firstDiffByte = i;
          break;
        }
      }
      alert = `PROMPT_CACHE_PREFIX_MUTATED:${this.lastPrefixHash!.slice(0, 10)}->${digest.slice(0, 10)}@byte=${firstDiffByte}`;
    }
    this.lastPrefixBytes = raw;
    this.lastPrefixHash = digest;
    return {
      prefix_sha256: digest,
      prefix_broke: broke,
      first_diff_byte: firstDiffByte,
      hit_ratio: this.lastHitRatio,
      alert,
    };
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
  readonly total_bytes: number;
  readonly storage_uri: string;
  readonly preview: string;
}

export interface ArtifactStorageBackend {
  writeText(key: string, content: string): string;
  readText(key: string): string | null;
  sweepExpired(options: { ttlSeconds: number; nowEpochSeconds?: number }): number;
}

function isUnderLocalTmp(targetDir: string): boolean {
  const resolved = path.resolve(targetDir);
  const candidates = [path.resolve(os.tmpdir()), path.resolve("/tmp")];
  for (const root of candidates) {
    const rel = path.relative(root, resolved);
    if (rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
      return true;
    }
  }
  return false;
}

export class LocalArtifactStorageBackend implements ArtifactStorageBackend {
  public readonly baseDir: string;

  public constructor(baseDir: string, options: { multiDay?: boolean } = {}) {
    const resolved = path.resolve(baseDir);
    if (options.multiDay && isUnderLocalTmp(resolved)) {
      throw new Error(
        "SHARED_STORAGE_REQUIRED_FOR_MULTI_DAY_OFFLOAD: multi-day tasks must use a shared OSS/S3 ArtifactStorageBackend instead of ephemeral local /tmp.",
      );
    }
    this.baseDir = resolved;
  }

  public writeText(key: string, content: string): string {
    fs.mkdirSync(this.baseDir, { recursive: true, mode: 0o700 });
    const safeKey = path.basename(key);
    const filePath = path.join(this.baseDir, safeKey);
    fs.writeFileSync(filePath, content, { encoding: "utf8", mode: 0o600 });
    return filePath;
  }

  public readText(key: string): string | null {
    const safeKey = path.basename(key);
    const filePath = path.join(this.baseDir, safeKey);
    if (!fs.existsSync(filePath)) return null;
    return fs.readFileSync(filePath, "utf8");
  }

  public sweepExpired(options: { ttlSeconds: number; nowEpochSeconds?: number }): number {
    if (!fs.existsSync(this.baseDir)) return 0;
    const now = options.nowEpochSeconds ?? Date.now() / 1000;
    let removed = 0;
    for (const entry of fs.readdirSync(this.baseDir)) {
      const full = path.join(this.baseDir, entry);
      try {
        const st = fs.statSync(full);
        if (st.isFile() && now - st.mtimeMs / 1000 >= options.ttlSeconds) {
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

export interface ObjectStoreClientProtocol {
  putObject(key: string, data: Uint8Array, metadata?: Record<string, string>): void;
  getObject(key: string): Uint8Array | null;
  listObjects(prefix: string): ReadonlyArray<readonly [string, number]>;
  deleteObject(key: string): void;
}

export class ObjectStoreArtifactBackend implements ArtifactStorageBackend {
  public readonly client: ObjectStoreClientProtocol;
  public readonly bucket: string;
  public readonly prefix: string;
  public readonly scheme: string;

  public constructor(
    client: ObjectStoreClientProtocol,
    options: { bucket: string; prefix?: string; scheme?: string },
  ) {
    if (!options.bucket.trim()) {
      throw new Error("ObjectStoreArtifactBackend requires a non-empty bucket name");
    }
    this.client = client;
    this.bucket = options.bucket.trim();
    this.prefix = (options.prefix ?? "task_outputs").trim().replace(/^\/+|\/+$/g, "");
    this.scheme = (options.scheme ?? "s3").trim() || "s3";
  }

  private fullKey(key: string): string {
    const safeKey = path.basename(key);
    return this.prefix ? `${this.prefix}/${safeKey}` : safeKey;
  }

  public writeText(key: string, content: string): string {
    const fk = this.fullKey(key);
    this.client.putObject(fk, Buffer.from(content, "utf8"), {
      content_type: "text/plain; charset=utf-8",
    });
    return `${this.scheme}://${this.bucket}/${fk}`;
  }

  public readText(key: string): string | null {
    const raw = this.client.getObject(this.fullKey(key));
    if (raw === null) return null;
    return Buffer.from(raw).toString("utf8");
  }

  public sweepExpired(options: { ttlSeconds: number; nowEpochSeconds?: number }): number {
    const now = options.nowEpochSeconds ?? Date.now() / 1000;
    const listPrefix = this.prefix ? `${this.prefix}/` : "";
    let removed = 0;
    for (const [objKey, lastModified] of this.client.listObjects(listPrefix)) {
      if (now - lastModified > options.ttlSeconds) {
        this.client.deleteObject(objKey);
        removed += 1;
      }
    }
    return removed;
  }
}

export class ArtifactOffloader {
  public readonly baseDir: string;
  public readonly charThreshold: number;
  public readonly byteThreshold: number;
  public readonly ttlSeconds: number;
  public readonly storageBackend: ArtifactStorageBackend;

  public constructor(
    baseDir: string,
    options: {
      charThreshold?: number;
      byteThreshold?: number;
      ttlSeconds?: number;
      multiDay?: boolean;
      storageBackend?: ArtifactStorageBackend | null;
    } = {},
  ) {
    this.baseDir = path.resolve(baseDir);
    this.charThreshold = Math.max(64, options.charThreshold ?? 30_000);
    this.byteThreshold = Math.max(256, options.byteThreshold ?? 51_200);
    this.ttlSeconds = Math.max(1, options.ttlSeconds ?? 86_400);
    this.storageBackend =
      options.storageBackend ??
      new LocalArtifactStorageBackend(this.baseDir, { multiDay: options.multiDay ?? false });
  }

  public offloadIfOversized(
    content: string,
    options: { prefix?: string; previewChars?: number } = {},
  ): [string, OffloadedArtifact | null] {
    const totalBytes = Buffer.byteLength(content, "utf8");
    if (content.length <= this.charThreshold && totalBytes <= this.byteThreshold) {
      return [content, null];
    }
    const digest = crypto.createHash("sha256").update(content, "utf8").digest("hex");
    const fname = `${options.prefix ?? "artifact"}_${digest.slice(0, 16)}.txt`;
    const storageUri = this.storageBackend.writeText(fname, content);
    const filePath =
      this.storageBackend instanceof LocalArtifactStorageBackend
        ? storageUri
        : path.join(this.baseDir, fname);
    const preview = content.slice(0, Math.max(32, options.previewChars ?? 1000));
    const art: OffloadedArtifact = {
      sha256: digest,
      path: filePath,
      total_chars: content.length,
      total_bytes: totalBytes,
      storage_uri: storageUri,
      preview,
    };
    return [
      `<persisted-output sha256="${digest}" chars="${content.length}" bytes="${totalBytes}" path="${storageUri}">${preview}</persisted-output>`,
      art,
    ];
  }

  public sweepExpired(options: { nowEpochSeconds?: number } = {}): number {
    return this.storageBackend.sweepExpired({
      ttlSeconds: this.ttlSeconds,
      nowEpochSeconds: options.nowEpochSeconds,
    });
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

export function enforcePayloadByteBudget<M extends CompactableMessage>(
  messages: readonly M[],
  options: { maxBytes?: number } = {},
): readonly [M[], boolean] {
  const maxBytes = Math.max(256, options.maxBytes ?? 28 * 1024 * 1024);
  const byteSize = (list: readonly M[]): number => Buffer.byteLength(canonicalizeJcs(list), "utf8");

  let working = messages.map((m) => ({ ...m }));
  if (byteSize(working) <= maxBytes) {
    return [working, false];
  }

  working = truncateToLastCompaction(working);
  if (byteSize(working) <= maxBytes) {
    return [working, true];
  }

  for (let i = 0; i < working.length; i += 1) {
    if (byteSize(working) <= maxBytes) break;
    const msg = working[i]!;
    if (msg.role === "system" || msg.pinned) continue;
    if (Buffer.byteLength(msg.content, "utf8") > 4096) {
      const head = msg.content.slice(0, 1024);
      const tail = msg.content.slice(-512);
      working[i] = {
        ...msg,
        content: `${head}\n...[PAYLOAD_BYTE_BUDGET_TRIMMED original_chars=${msg.content.length}]...\n${tail}`,
      };
    }
  }

  while (working.length > 2 && byteSize(working) > maxBytes) {
    const dropIdx = working.findIndex(
      (m, idx) => idx < working.length - 1 && m.role !== "system" && !m.pinned,
    );
    if (dropIdx < 0) break;
    working = working.filter((_m, idx) => idx !== dropIdx);
  }
  return [working, true];
}

export class HysteresisCompactionController {
  public readonly highWatermark: number;
  public readonly lowWatermark: number;
  public readonly highWatermarkRatio: number;
  public readonly lowWatermarkRatio: number;

  public constructor(options: {
    highWatermark?: number;
    lowWatermark?: number;
    highWatermarkRatio?: number;
    lowWatermarkRatio?: number;
  } = {}) {
    this.highWatermark = Math.max(4, options.highWatermark ?? 50);
    this.lowWatermark = Math.max(2, Math.min(this.highWatermark - 1, options.lowWatermark ?? 30));
    this.highWatermarkRatio = Math.max(0.5, Math.min(0.95, options.highWatermarkRatio ?? 0.8));
    this.lowWatermarkRatio = Math.max(
      0.2,
      Math.min(this.highWatermarkRatio - 0.1, options.lowWatermarkRatio ?? 0.4),
    );
  }

  public shouldSawtoothCompact(options: {
    currentTokens: number;
    maxContextTokens: number;
    staleBytes?: number;
    staleByteThreshold?: number;
  }): boolean {
    if ((options.staleBytes ?? 0) >= (options.staleByteThreshold ?? 65_536)) {
      return true;
    }
    if (options.maxContextTokens <= 0) return false;
    return options.currentTokens / options.maxContextTokens >= this.highWatermarkRatio;
  }

  public sawtoothTargetTokens(maxContextTokens: number): number {
    return Math.max(1, Math.floor(maxContextTokens * this.lowWatermarkRatio));
  }

  public compactIfNeeded<M extends CompactableMessage>(messages: readonly M[]): M[] {
    const cur = truncateToLastCompaction(messages);
    if (cur.length < this.highWatermark) return cur;
    return projectToolPairClosure(cur, { targetCount: this.lowWatermark });
  }
}

export interface SpeculativePrewarmStatus {
  readonly status: "scheduled" | "executed" | "deduped" | "skipped_short" | "cancelled";
  readonly prefix_sha256: string;
}

export class SpeculativeCachePrewarmer {
  public readonly debounceMs: number;
  public readonly minPrefixChars: number;
  public readonly dedupTtlMs: number;
  private readonly warmed = new Map<string, number>();
  private readonly pending = new Map<
    string,
    { timer: ReturnType<typeof setTimeout>; cancelled: boolean; done: Promise<void> }
  >();
  public scheduledCount = 0;
  public executedCount = 0;
  public dedupedCount = 0;
  public cancelledCount = 0;

  public constructor(options: {
    debounceMs?: number;
    minPrefixChars?: number;
    dedupTtlSeconds?: number;
  } = {}) {
    this.debounceMs = Math.max(0, options.debounceMs ?? 250);
    this.minPrefixChars = Math.max(64, options.minPrefixChars ?? 1024);
    this.dedupTtlMs = Math.max(5_000, (options.dedupTtlSeconds ?? 240) * 1000);
  }

  private pruneWarmed(nowMs: number): void {
    for (const [k, exp] of this.warmed.entries()) {
      if (nowMs > exp) this.warmed.delete(k);
    }
  }

  public schedulePrewarm(options: {
    sessionKey: string;
    prefixBytes: Buffer | string;
    prewarmFn: () => Promise<unknown>;
  }): SpeculativePrewarmStatus {
    const raw =
      typeof options.prefixBytes === "string"
        ? Buffer.from(options.prefixBytes, "utf8")
        : options.prefixBytes;
    const digest = crypto.createHash("sha256").update(raw).digest("hex");
    if (raw.length < this.minPrefixChars) {
      return { status: "skipped_short", prefix_sha256: digest };
    }
    const nowMs = Date.now();
    this.pruneWarmed(nowMs);
    const warmKey = `${options.sessionKey}:${digest}`;
    if (this.warmed.has(warmKey)) {
      this.dedupedCount += 1;
      return { status: "deduped", prefix_sha256: digest };
    }

    const existing = this.pending.get(options.sessionKey);
    if (existing) {
      existing.cancelled = true;
      clearTimeout(existing.timer);
      this.pending.delete(options.sessionKey);
      this.cancelledCount += 1;
    }

    let resolveDone!: () => void;
    const done = new Promise<void>((res) => {
      resolveDone = res;
    });
    const entry = {
      timer: undefined as unknown as ReturnType<typeof setTimeout>,
      cancelled: false,
      done,
    };
    entry.timer = setTimeout(() => {
      void (async () => {
        try {
          if (entry.cancelled) return;
          await options.prewarmFn();
          if (!entry.cancelled) {
            this.warmed.set(warmKey, Date.now() + this.dedupTtlMs);
            this.executedCount += 1;
          }
        } catch {
          // Best-effort speculative warm must never throw unhandled rejections
        } finally {
          if (this.pending.get(options.sessionKey) === entry) {
            this.pending.delete(options.sessionKey);
          }
          resolveDone();
        }
      })();
    }, this.debounceMs);

    this.pending.set(options.sessionKey, entry);
    this.scheduledCount += 1;
    return { status: "scheduled", prefix_sha256: digest };
  }

  public cancelPending(sessionKey?: string): number {
    const keys = sessionKey !== undefined ? [sessionKey] : [...this.pending.keys()];
    let cancelled = 0;
    for (const k of keys) {
      const entry = this.pending.get(k);
      if (entry) {
        entry.cancelled = true;
        clearTimeout(entry.timer);
        this.pending.delete(k);
        this.cancelledCount += 1;
        cancelled += 1;
      }
    }
    return cancelled;
  }

  public async flush(sessionKey?: string): Promise<void> {
    const keys = sessionKey !== undefined ? [sessionKey] : [...this.pending.keys()];
    const promises = keys
      .map((k) => this.pending.get(k)?.done)
      .filter((p): p is Promise<void> => p !== undefined);
    await Promise.all(promises);
  }
}
