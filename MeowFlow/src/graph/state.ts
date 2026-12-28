/**
 * Typed State Channels, DeltaChannel (O(N) checkpoints), and oversized payload offloading.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { sha256Hex } from "../domain/ports.js";

function cloneVal<T>(value: T): T {
  return structuredClone(value);
}

function toArrayFromIterable(value: unknown): unknown[] {
  if (Array.isArray(value)) return cloneVal(value);
  if (value instanceof Set) return cloneVal([...value]);
  if (
    value !== null &&
    typeof value === "object" &&
    Symbol.iterator in value &&
    typeof (value as Iterable<unknown>)[Symbol.iterator] === "function"
  ) {
    return cloneVal(Array.from(value as Iterable<unknown>));
  }
  return [];
}

export class Overwrite {
  public readonly value: unknown;

  public constructor(value: unknown) {
    this.value = value;
    Object.freeze(this);
  }
}

export class RemoveItem {
  public readonly item_id: string;

  public constructor(itemId: string) {
    this.item_id = itemId;
    Object.freeze(this);
  }
}

export interface DeltaSnapshot {
  readonly step: number;
  readonly items: readonly unknown[];
}

export class ChannelConflictError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ChannelConflictError";
  }
}

export interface BaseChannel {
  readonly name: string;
  readonly tracked: boolean;
  default(): unknown;
  update(current: unknown, values: readonly unknown[]): unknown;
  onSuperstepEnd(current: unknown): unknown;
}

export class LastValue implements BaseChannel {
  public readonly name: string;
  public readonly tracked = true;
  private readonly defaultValue: unknown;

  public constructor(name: string, defaultValue: unknown = null) {
    this.name = name;
    this.defaultValue = defaultValue;
  }

  public default(): unknown {
    return cloneVal(this.defaultValue);
  }

  public update(current: unknown, values: readonly unknown[]): unknown {
    if (values.length === 0) return current;
    if (values.length > 1) {
      throw new ChannelConflictError(
        `Channel '${this.name}' (LastValue) received ${values.length} writes in one superstep`,
      );
    }
    const val = values[0];
    return val instanceof Overwrite ? cloneVal(val.value) : cloneVal(val);
  }

  public onSuperstepEnd(current: unknown): unknown {
    return current;
  }
}

export class AnyValue implements BaseChannel {
  public readonly name: string;
  public readonly tracked = true;
  private readonly defaultValue: unknown;

  public constructor(name: string, defaultValue: unknown = null) {
    this.name = name;
    this.defaultValue = defaultValue;
  }

  public default(): unknown {
    return cloneVal(this.defaultValue);
  }

  public update(current: unknown, values: readonly unknown[]): unknown {
    if (values.length === 0) return current;
    const val = values[values.length - 1];
    return val instanceof Overwrite ? cloneVal(val.value) : cloneVal(val);
  }

  public onSuperstepEnd(current: unknown): unknown {
    return current;
  }
}

export class BinaryOperatorAggregate<T = unknown> implements BaseChannel {
  public readonly name: string;
  public readonly tracked = true;
  private readonly operator: (acc: T, val: T) => T;
  private readonly defaultFactory: () => T;

  public constructor(
    name: string,
    operator: (acc: T, val: T) => T,
    defaultFactory: () => T,
  ) {
    this.name = name;
    this.operator = operator;
    this.defaultFactory = defaultFactory;
  }

  public default(): T {
    return this.defaultFactory();
  }

  public update(current: unknown, values: readonly unknown[]): T {
    let acc = cloneVal(current) as T;
    for (const val of values) {
      if (val instanceof Overwrite) {
        acc = cloneVal(val.value) as T;
      } else {
        acc = this.operator(acc, cloneVal(val) as T);
      }
    }
    return acc;
  }

  public onSuperstepEnd(current: unknown): unknown {
    return current;
  }
}

export class EphemeralValue implements BaseChannel {
  public readonly name: string;
  public readonly tracked = true;
  private readonly defaultValue: unknown;

  public constructor(name: string, defaultValue: unknown = null) {
    this.name = name;
    this.defaultValue = defaultValue;
  }

  public default(): unknown {
    return cloneVal(this.defaultValue);
  }

  public update(current: unknown, values: readonly unknown[]): unknown {
    if (values.length === 0) return current;
    const val = values[values.length - 1];
    return val instanceof Overwrite ? cloneVal(val.value) : cloneVal(val);
  }

  public onSuperstepEnd(): unknown {
    return this.default();
  }
}

export class UntrackedValue implements BaseChannel {
  public readonly name: string;
  public readonly tracked = false;
  private readonly defaultValue: unknown;

  public constructor(name: string, defaultValue: unknown = null) {
    this.name = name;
    this.defaultValue = defaultValue;
  }

  public default(): unknown {
    return cloneVal(this.defaultValue);
  }

  public update(current: unknown, values: readonly unknown[]): unknown {
    if (values.length === 0) return current;
    const val = values[values.length - 1];
    return val instanceof Overwrite ? cloneVal(val.value) : cloneVal(val);
  }

  public onSuperstepEnd(current: unknown): unknown {
    return current;
  }
}

export class Topic implements BaseChannel {
  public readonly name: string;
  public readonly tracked = true;
  private readonly accumulate: boolean;

  public constructor(name: string, options: { accumulate?: boolean } = {}) {
    this.name = name;
    this.accumulate = options.accumulate ?? false;
  }

  public default(): unknown[] {
    return [];
  }

  public update(current: unknown, values: readonly unknown[]): unknown[] {
    let base: unknown[] =
      this.accumulate && Array.isArray(current) ? cloneVal(current) : [];
    for (const val of values) {
      if (val instanceof Overwrite) {
        base = toArrayFromIterable(val.value);
      } else if (Array.isArray(val)) {
        base.push(...cloneVal(val));
      } else {
        base.push(cloneVal(val));
      }
    }
    return base;
  }

  public onSuperstepEnd(current: unknown): unknown {
    return this.accumulate ? current : [];
  }
}

export class NamedBarrierValue implements BaseChannel {
  public readonly name: string;
  public readonly tracked = true;
  public readonly required_names: ReadonlySet<string>;

  public constructor(name: string, requiredNames: Iterable<string>) {
    const req = new Set(requiredNames);
    if (req.size === 0) {
      throw new Error("NamedBarrierValue requires at least one producer name");
    }
    this.name = name;
    this.required_names = req;
  }

  public default(): { seen: string[]; ready: boolean } {
    return { seen: [], ready: false };
  }

  public update(current: unknown, values: readonly unknown[]): { seen: string[]; ready: boolean } {
    let seen = new Set<string>(
      current && typeof current === "object" && Array.isArray((current as { seen?: unknown }).seen)
        ? ((current as { seen: string[] }).seen)
        : [],
    );
    for (const val of values) {
      if (val instanceof Overwrite) {
        seen = new Set(toArrayFromIterable(val.value).map(String));
      } else if (typeof val === "string") {
        seen.add(val);
      } else if (Array.isArray(val) || val instanceof Set) {
        for (const v of val) seen.add(String(v));
      }
    }
    const ready = [...this.required_names].every((r) => seen.has(r));
    return { seen: [...seen].sort(), ready };
  }

  public onSuperstepEnd(current: unknown): { seen: string[]; ready: boolean } {
    if (
      current &&
      typeof current === "object" &&
      (current as { ready?: boolean }).ready === true
    ) {
      return this.default();
    }
    return current && typeof current === "object"
      ? (current as { seen: string[]; ready: boolean })
      : this.default();
  }
}

export class MessageLogChannel implements BaseChannel {
  public readonly name: string;
  public readonly tracked = true;
  private readonly idKey: string;

  public constructor(name: string, options: { idKey?: string } = {}) {
    this.name = name;
    this.idKey = options.idKey ?? "id";
  }

  public default(): Array<Record<string, unknown>> {
    return [];
  }

  public update(current: unknown, values: readonly unknown[]): Array<Record<string, unknown>> {
    let items: Array<Record<string, unknown>> = Array.isArray(current)
      ? (cloneVal(current) as Array<Record<string, unknown>>)
      : [];
    for (const raw of values) {
      if (raw instanceof Overwrite) {
        items = toArrayFromIterable(raw.value) as Array<Record<string, unknown>>;
        continue;
      }
      const batch = Array.isArray(raw) ? raw : [raw];
      for (const entry of batch) {
        if (entry instanceof RemoveItem) {
          items = items.filter((x) => x[this.idKey] !== entry.item_id);
        } else if (entry && typeof entry === "object" && !Array.isArray(entry)) {
          const rec = entry as Record<string, unknown>;
          const entryId = rec[this.idKey];
          if (entryId !== undefined && entryId !== null) {
            const idx = items.findIndex((x) => x[this.idKey] === entryId);
            if (idx >= 0) {
              items[idx] = cloneVal(rec);
            } else {
              items.push(cloneVal(rec));
            }
          } else {
            items.push(cloneVal(rec));
          }
        }
      }
    }
    return items;
  }

  public onSuperstepEnd(current: unknown): unknown {
    return current;
  }
}

export class DeltaChannel implements BaseChannel {
  public readonly name: string;
  public readonly tracked = true;
  public readonly snapshot_frequency: number;

  public constructor(name: string, options: { snapshotFrequency?: number } = {}) {
    const freq = options.snapshotFrequency ?? 50;
    if (freq < 1) {
      throw new Error("snapshot_frequency must be >= 1");
    }
    this.name = name;
    this.snapshot_frequency = freq;
  }

  public default(): unknown[] {
    return [];
  }

  public update(current: unknown, values: readonly unknown[]): unknown[] {
    let items: unknown[] = Array.isArray(current) ? cloneVal(current) : [];
    for (const val of values) {
      if (val instanceof Overwrite) {
        items = toArrayFromIterable(val.value);
      } else if (val instanceof RemoveItem) {
        items = items.filter(
          (x) => !(x && typeof x === "object" && !Array.isArray(x) && (x as Record<string, unknown>)["id"] === val.item_id),
        );
      } else if (Array.isArray(val)) {
        for (const entry of val) {
          if (entry instanceof RemoveItem) {
            items = items.filter(
              (x) =>
                !(
                  x &&
                  typeof x === "object" &&
                  !Array.isArray(x) &&
                  (x as Record<string, unknown>)["id"] === entry.item_id
                ),
            );
          } else {
            items.push(cloneVal(entry));
          }
        }
      } else {
        items.push(cloneVal(val));
      }
    }
    return items;
  }

  public onSuperstepEnd(current: unknown): unknown {
    return current;
  }

  public static encodeDeltaEntry(val: unknown): Record<string, unknown> {
    if (val instanceof Overwrite) {
      return {
        __delta_envelope__: "v1",
        kind: "overwrite",
        payload: cloneVal(val.value),
      };
    }
    if (val instanceof RemoveItem) {
      return {
        __delta_envelope__: "v1",
        kind: "remove",
        payload: val.item_id,
      };
    }
    return {
      __delta_envelope__: "v1",
      kind: "item",
      payload: cloneVal(val),
    };
  }

  public static reconstructFromDeltas(
    baseSnapshot: DeltaSnapshot | null,
    deltas: ReadonlyArray<readonly unknown[]>,
  ): unknown[] {
    let items: unknown[] = baseSnapshot ? cloneVal([...baseSnapshot.items]) : [];
    for (const delta of deltas) {
      for (const entry of delta) {
        if (
          entry &&
          typeof entry === "object" &&
          !Array.isArray(entry) &&
          Object.hasOwn(entry, "__delta_envelope__") &&
          (entry as Record<string, unknown>)["__delta_envelope__"] === "v1" &&
          Object.hasOwn(entry, "kind") &&
          Object.hasOwn(entry, "payload") &&
          Object.keys(entry).length === 3
        ) {
          const rec = entry as Record<string, unknown>;
          const kind = rec["kind"];
          if (kind === "overwrite") {
            items = toArrayFromIterable(rec["payload"]);
            continue;
          }
          if (kind === "remove") {
            const remId = rec["payload"];
            items = items.filter(
              (x) =>
                !(
                  x &&
                  typeof x === "object" &&
                  !Array.isArray(x) &&
                  (x as Record<string, unknown>)["id"] === remId
                ),
            );
            continue;
          }
          if (kind === "item") {
            items.push(cloneVal(rec["payload"]));
            continue;
          }
        }
        // Any non-envelope object (including untrusted { __overwrite__: true } or { __remove__: true })
        // is strictly treated as plain data, never as a control instruction.
        items.push(cloneVal(entry));
      }
    }
    return items;
  }
}

const SAFE_DIGEST_RE = /^[0-9a-f]{64}$/;
const DEFAULT_PROCESS_BLOB_HMAC_SECRET = crypto.randomBytes(32).toString("hex");

export interface BlobStoreProtocol {
  put(digest: string, content: string): void;
  get(digest: string): string | null;
  has(digest: string): boolean;
}

export class InMemoryBlobStore implements BlobStoreProtocol {
  private readonly blobs = new Map<string, string>();

  public put(digest: string, content: string): void {
    this.blobs.set(digest, content);
  }

  public get(digest: string): string | null {
    return this.blobs.get(digest) ?? null;
  }

  public has(digest: string): boolean {
    return this.blobs.has(digest);
  }
}

export class FileSystemBlobStore implements BlobStoreProtocol {
  private readonly root: string;

  public constructor(rootDir: string) {
    this.root = path.resolve(rootDir);
    fs.mkdirSync(this.root, { recursive: true });
  }

  private blobPath(digest: string): string {
    if (!SAFE_DIGEST_RE.test(digest)) {
      throw new Error(`Invalid SHA-256 blob digest '${digest}'`);
    }
    const target = path.resolve(this.root, `${digest}.blob`);
    const rel = path.relative(this.root, target);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error("Blob path escape rejected");
    }
    return target;
  }

  public put(digest: string, content: string): void {
    const target = this.blobPath(digest);
    if (fs.existsSync(target)) return;
    const tmp = path.join(this.root, `.${digest}.tmp.${process.pid}.${Date.now()}`);
    fs.writeFileSync(tmp, content, "utf8");
    fs.renameSync(tmp, target);
  }

  public get(digest: string): string | null {
    const target = this.blobPath(digest);
    if (!fs.existsSync(target)) return null;
    return fs.readFileSync(target, "utf8");
  }

  public has(digest: string): boolean {
    return fs.existsSync(this.blobPath(digest));
  }
}

export class SQLiteBlobStore implements BlobStoreProtocol {
  private readonly conn: DatabaseSync;
  private closed = false;

  public constructor(dbPath = ":memory:") {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
    }
    this.conn = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      this.conn.exec("PRAGMA journal_mode=WAL;");
    }
    this.conn.exec("PRAGMA busy_timeout = 5000;");
    this.conn.exec(
      "CREATE TABLE IF NOT EXISTS meowflow_blobs (sha256 TEXT PRIMARY KEY, content TEXT NOT NULL);",
    );
  }

  public close(): void {
    if (!this.closed) {
      this.closed = true;
      this.conn.close();
    }
  }

  public put(digest: string, content: string): void {
    if (!SAFE_DIGEST_RE.test(digest)) {
      throw new Error(`Invalid SHA-256 blob digest '${digest}'`);
    }
    this.conn
      .prepare("INSERT OR IGNORE INTO meowflow_blobs (sha256, content) VALUES (?, ?)")
      .run(digest, content);
  }

  public get(digest: string): string | null {
    if (!SAFE_DIGEST_RE.test(digest)) {
      throw new Error(`Invalid SHA-256 blob digest '${digest}'`);
    }
    const row = this.conn
      .prepare("SELECT content FROM meowflow_blobs WHERE sha256 = ?")
      .get(digest) as { content?: unknown } | undefined;
    return row && typeof row.content === "string" ? row.content : null;
  }

  public has(digest: string): boolean {
    return this.get(digest) !== null;
  }
}

export class BlobOffloadStore {
  public readonly threshold_bytes: number;
  public readonly backend: BlobStoreProtocol;
  private readonly recursive: boolean;
  private readonly hmacSecret: string;
  private readonly defaultScope: string;

  public constructor(
    options: {
      thresholdBytes?: number;
      backend?: BlobStoreProtocol | null;
      recursive?: boolean;
      hmacSecret?: string | null;
      tenantId?: string | null;
      threadId?: string | null;
    } = {},
  ) {
    this.threshold_bytes = options.thresholdBytes ?? 16_384;
    this.backend = options.backend ?? new InMemoryBlobStore();
    this.recursive = options.recursive ?? true;
    const envSecret = (
      process.env["MEOWFLOW_BLOB_HMAC_SECRET"] ??
      process.env["MEOWFLOW_HMAC_SECRET"] ??
      process.env["MEOW_HMAC_SECRET"] ??
      ""
    ).trim();
    this.hmacSecret =
      options.hmacSecret && options.hmacSecret.trim().length > 0
        ? options.hmacSecret.trim()
        : envSecret || DEFAULT_PROCESS_BLOB_HMAC_SECRET;
    const tenant = options.tenantId?.trim() ?? "";
    const thread = options.threadId?.trim() ?? "";
    this.defaultScope = tenant || thread ? `${tenant}\0${thread}` : "";
  }

  private resolveScope(options?: { tenantId?: string | null; threadId?: string | null }): string {
    if (options && (options.tenantId != null || options.threadId != null)) {
      const t = options.tenantId?.trim() ?? "";
      const th = options.threadId?.trim() ?? "";
      return t || th ? `${t}\0${th}` : "";
    }
    return this.defaultScope;
  }

  private storageKey(digest: string, scope: string): string {
    return scope ? sha256Hex(`${scope}\0${digest}`) : digest;
  }

  private signPointer(digest: string, byteLen: number, scope: string): string {
    return crypto
      .createHmac("sha256", this.hmacSecret)
      .update(`offload_v1\0${scope}\0${digest}\0${byteLen}`, "utf8")
      .digest("hex");
  }

  private isAuthenticatedPointer(rec: Record<string, unknown>, scope: string): boolean {
    if (
      !Object.hasOwn(rec, "__meowflow_offload__") ||
      rec["__meowflow_offload__"] !== true ||
      typeof rec["sha256"] !== "string" ||
      !SAFE_DIGEST_RE.test(rec["sha256"]) ||
      typeof rec["byte_length"] !== "number" ||
      !Number.isFinite(rec["byte_length"]) ||
      typeof rec["sig"] !== "string" ||
      !/^[0-9a-f]{64}$/.test(rec["sig"])
    ) {
      return false;
    }
    const expected = this.signPointer(rec["sha256"], rec["byte_length"], scope);
    return crypto.timingSafeEqual(Buffer.from(rec["sig"], "utf8"), Buffer.from(expected, "utf8"));
  }

  public maybeOffload(
    value: unknown,
    options?: { tenantId?: string | null; threadId?: string | null },
  ): unknown {
    const scope = this.resolveScope(options);
    if (typeof value === "string") {
      const byteLen = Buffer.byteLength(value, "utf8");
      if (byteLen > this.threshold_bytes) {
        const digest = sha256Hex(value);
        this.backend.put(this.storageKey(digest, scope), value);
        return {
          __meowflow_offload__: true,
          sha256: digest,
          preview: Array.from(value).slice(0, 256).join(""),
          byte_length: byteLen,
          sig: this.signPointer(digest, byteLen, scope),
        };
      }
      return value;
    }
    if (!this.recursive) return value;
    if (Array.isArray(value)) {
      return value.map((item) => this.maybeOffload(item, options));
    }
    if (value && typeof value === "object") {
      const rec = value as Record<string, unknown>;
      if (rec["__meowflow_offload__"] === true) {
        if (this.isAuthenticatedPointer(rec, scope)) {
          return cloneVal(rec);
        }
        // Untrusted object carrying __meowflow_offload__: escape it and process its fields as plain data.
        const inner: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(rec)) {
          inner[k] = this.maybeOffload(v, options);
        }
        return { __meowflow_escaped_offload__: true, value: inner };
      }
      if (rec["__delta_ref__"] === true) {
        return cloneVal(rec);
      }
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(rec)) {
        out[k] = this.maybeOffload(v, options);
      }
      return out;
    }
    return value;
  }

  public rehydrate(
    value: unknown,
    options?: { tenantId?: string | null; threadId?: string | null },
  ): unknown {
    const scope = this.resolveScope(options);
    if (value && typeof value === "object" && !Array.isArray(value)) {
      const rec = value as Record<string, unknown>;
      if (
        Object.hasOwn(rec, "__meowflow_escaped_offload__") &&
        rec["__meowflow_escaped_offload__"] === true &&
        Object.hasOwn(rec, "value") &&
        Object.keys(rec).length === 2 &&
        rec["value"] !== null &&
        typeof rec["value"] === "object" &&
        !Array.isArray(rec["value"])
      ) {
        const innerOut: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(rec["value"] as Record<string, unknown>)) {
          innerOut[k] = this.rehydrate(v, options);
        }
        return innerOut;
      }
      if (rec["__meowflow_offload__"] === true) {
        if (!this.isAuthenticatedPointer(rec, scope)) {
          throw new Error("Untrusted or tampered offload pointer rejected");
        }
        const digest = String(rec["sha256"]);
        const blob = this.backend.get(this.storageKey(digest, scope));
        if (blob === null) {
          throw new Error(`Offloaded blob '${digest}' not found`);
        }
        if (sha256Hex(blob) !== digest) {
          throw new Error(`Offloaded blob integrity mismatch for '${digest}'`);
        }
        return blob;
      }
    }
    if (!this.recursive) return value;
    if (Array.isArray(value)) {
      return value.map((item) => this.rehydrate(item, options));
    }
    if (value && typeof value === "object") {
      const rec = value as Record<string, unknown>;
      if (rec["__delta_ref__"] === true) {
        return cloneVal(rec);
      }
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(rec)) {
        out[k] = this.rehydrate(v, options);
      }
      return out;
    }
    return value;
  }
}

export class StateSchema {
  private readonly channelMap = new Map<string, BaseChannel>();
  private readonly offloadStore: BlobOffloadStore | null;

  public constructor(
    channels: readonly BaseChannel[],
    options: { offloadStore?: BlobOffloadStore | null } = {},
  ) {
    for (const ch of channels) {
      if (this.channelMap.has(ch.name)) {
        throw new Error(`Duplicate channel name '${ch.name}'`);
      }
      this.channelMap.set(ch.name, ch);
    }
    this.offloadStore = options.offloadStore ?? null;
  }

  public registerChannelIfMissing(channel: BaseChannel): void {
    if (!this.channelMap.has(channel.name)) {
      this.channelMap.set(channel.name, channel);
    }
  }

  public get channels(): Record<string, BaseChannel> {
    return Object.fromEntries(this.channelMap.entries());
  }

  public initialState(seed?: Record<string, unknown> | null): Record<string, unknown> {
    const state: Record<string, unknown> = {};
    for (const [name, ch] of this.channelMap.entries()) {
      state[name] = ch.default();
    }
    if (seed) {
      for (const [key, value] of Object.entries(seed)) {
        const ch = this.channelMap.get(key);
        if (ch) {
          state[key] = ch.update(state[key], [value]);
        } else {
          state[key] = cloneVal(value);
        }
      }
    }
    return state;
  }

  public applyWrites(
    state: Record<string, unknown>,
    writesByChannel: Record<string, readonly unknown[]>,
  ): Record<string, unknown> {
    const nextState = cloneVal(state);
    for (const key of Object.keys(writesByChannel).sort()) {
      const values = writesByChannel[key]!;
      if (values.length === 0) continue;
      const ch = this.channelMap.get(key);
      if (ch) {
        const cur = key in nextState ? nextState[key] : ch.default();
        nextState[key] = ch.update(cur, values);
      } else {
        if (values.length > 1) {
          throw new ChannelConflictError(
            `Implicit LastValue key '${key}' received ${values.length} writes in one superstep`,
          );
        }
        const val = values[0];
        nextState[key] = val instanceof Overwrite ? cloneVal(val.value) : cloneVal(val);
      }
    }
    return nextState;
  }

  public finalizeSuperstep(state: Record<string, unknown>): Record<string, unknown> {
    const nextState = cloneVal(state);
    for (const [name, ch] of this.channelMap.entries()) {
      if (name in nextState) {
        nextState[name] = ch.onSuperstepEnd(nextState[name]);
      }
    }
    return nextState;
  }

  public serializeForCheckpoint(state: Record<string, unknown>): Record<string, unknown> {
    const persisted: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(state)) {
      const ch = this.channelMap.get(key);
      if (ch && !ch.tracked) {
        continue;
      }
      persisted[key] = this.offloadStore
        ? this.offloadStore.maybeOffload(value)
        : cloneVal(value);
    }
    return persisted;
  }

  public restoreFromCheckpoint(persisted: Record<string, unknown>): Record<string, unknown> {
    const restored = this.initialState();
    for (const [key, value] of Object.entries(persisted)) {
      restored[key] = this.offloadStore
        ? this.offloadStore.rehydrate(value)
        : cloneVal(value);
    }
    return restored;
  }
}
