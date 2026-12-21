/**
 * Typed State Channels, DeltaChannel (O(N) checkpoints), and oversized payload offloading.
 */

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
      } else if (Array.isArray(val)) {
        items.push(...cloneVal(val));
      } else {
        items.push(cloneVal(val));
      }
    }
    return items;
  }

  public onSuperstepEnd(current: unknown): unknown {
    return current;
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
          (entry as Record<string, unknown>)["__overwrite__"] === true
        ) {
          const v = (entry as Record<string, unknown>)["value"];
          items = toArrayFromIterable(v);
        } else {
          items.push(cloneVal(entry));
        }
      }
    }
    return items;
  }
}

export class BlobOffloadStore {
  public readonly threshold_bytes: number;
  private readonly blobs = new Map<string, string>();

  public constructor(options: { thresholdBytes?: number } = {}) {
    this.threshold_bytes = options.thresholdBytes ?? 16_384;
  }

  public maybeOffload(value: unknown): unknown {
    if (typeof value === "string") {
      const byteLen = Buffer.byteLength(value, "utf8");
      if (byteLen > this.threshold_bytes) {
        const digest = sha256Hex(value);
        this.blobs.set(digest, value);
        return {
          __meowflow_offload__: true,
          sha256: digest,
          preview: Array.from(value).slice(0, 256).join(""),
          byte_length: byteLen,
        };
      }
    }
    return value;
  }

  public rehydrate(value: unknown): unknown {
    if (
      value &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      (value as Record<string, unknown>)["__meowflow_offload__"] === true
    ) {
      const digest = String((value as Record<string, unknown>)["sha256"]);
      const blob = this.blobs.get(digest);
      if (blob === undefined) {
        throw new Error(`Offloaded blob '${digest}' not found`);
      }
      if (sha256Hex(blob) !== digest) {
        throw new Error(`Offloaded blob integrity mismatch for '${digest}'`);
      }
      return blob;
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
