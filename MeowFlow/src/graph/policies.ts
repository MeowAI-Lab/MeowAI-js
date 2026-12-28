/**
 * Node-level fault-tolerance policies: exponential+jitter retry, wall timeout & pluggable cache.
 */

import type { RngPort } from "../domain/ports.js";
import { Command, Send } from "./primitives.js";

function assertFiniteNumber(name: string, value: number, min: number, strictMin = false): number {
  if (!Number.isFinite(value) || (strictMin ? value <= min : value < min)) {
    throw new RangeError(
      `${name} must be a finite number ${strictMin ? ">" : ">="} ${min}, got ${String(value)}`,
    );
  }
  return value;
}

function cloneNodeCacheValue(value: unknown): unknown {
  if (value instanceof Command) {
    let clonedGoto: string | readonly (string | Send)[] | null = null;
    if (Array.isArray(value.goto)) {
      clonedGoto = value.goto.map((item) =>
        item instanceof Send
          ? new Send(item.node, structuredClone(item.payload), item.task_id)
          : item,
      );
    } else if (typeof value.goto === "string") {
      clonedGoto = value.goto;
    }
    return new Command({
      update: structuredClone(value.update),
      goto: clonedGoto,
      graph: value.graph,
      resume: value.resume ? structuredClone(value.resume) : null,
    });
  }
  if (value instanceof Send) {
    return new Send(value.node, structuredClone(value.payload), value.task_id);
  }
  return structuredClone(value);
}

export class NodeRetryPolicy {
  public readonly max_attempts: number;
  public readonly backoff_seconds: number;
  public readonly exponential_base: number;
  public readonly max_backoff_seconds: number;
  public readonly jitter: boolean;

  public constructor(
    options: {
      maxAttempts?: number;
      backoffSeconds?: number;
      exponentialBase?: number;
      maxBackoffSeconds?: number;
      jitter?: boolean;
    } = {},
  ) {
    const rawMaxAttempts = options.maxAttempts ?? 1;
    if (!Number.isFinite(rawMaxAttempts)) {
      throw new RangeError(`maxAttempts must be finite, got ${String(rawMaxAttempts)}`);
    }
    this.max_attempts = Math.max(1, Math.trunc(rawMaxAttempts));
    this.backoff_seconds = assertFiniteNumber("backoffSeconds", options.backoffSeconds ?? 0.0, 0);
    this.exponential_base = assertFiniteNumber(
      "exponentialBase",
      options.exponentialBase ?? 2.0,
      1,
    );
    this.max_backoff_seconds = assertFiniteNumber(
      "maxBackoffSeconds",
      options.maxBackoffSeconds ?? 30.0,
      0,
    );
    this.jitter = options.jitter ?? true;
    Object.freeze(this);
  }

  public computeDelay(attempt: number, rng?: RngPort | null): number {
    if (this.backoff_seconds <= 0.0) return 0.0;
    const exponent = Math.max(0, Math.floor(attempt) - 1);
    const raw = this.backoff_seconds * this.exponential_base ** exponent;
    const capped = Math.min(this.max_backoff_seconds, raw);
    if (!this.jitter || !rng) return capped;
    return capped * rng.random();
  }
}

export class NodeTimeoutPolicy {
  public readonly timeout_seconds: number;

  public constructor(options: { timeoutSeconds?: number } = {}) {
    this.timeout_seconds = assertFiniteNumber(
      "timeoutSeconds",
      options.timeoutSeconds ?? 60.0,
      0,
      true,
    );
    Object.freeze(this);
  }
}

export interface NodeCacheBackend {
  get(key: string, options: { nowMonotonic: number }): [boolean, unknown];
  set(
    key: string,
    value: unknown,
    options: { nowMonotonic: number; ttlSeconds?: number | null },
  ): void;
}

export class InMemoryNodeCache implements NodeCacheBackend {
  private readonly maxEntries: number;
  private readonly entries = new Map<string, { value: unknown; expiresAt: number | null }>();

  public constructor(options: { maxEntries?: number } = {}) {
    const rawMax = options.maxEntries ?? 1024;
    if (!Number.isFinite(rawMax) || rawMax < 1) {
      throw new RangeError(`maxEntries must be a finite number >= 1, got ${String(rawMax)}`);
    }
    this.maxEntries = Math.max(1, Math.trunc(rawMax));
  }

  public get(key: string, options: { nowMonotonic: number }): [boolean, unknown] {
    const entry = this.entries.get(key);
    if (!entry) return [false, undefined];
    if (entry.expiresAt !== null && options.nowMonotonic >= entry.expiresAt) {
      this.entries.delete(key);
      return [false, undefined];
    }
    return [true, cloneNodeCacheValue(entry.value)];
  }

  public set(
    key: string,
    value: unknown,
    options: { nowMonotonic: number; ttlSeconds?: number | null },
  ): void {
    if (options.ttlSeconds !== undefined && options.ttlSeconds !== null) {
      assertFiniteNumber("ttlSeconds", options.ttlSeconds, 0);
    }
    if (this.entries.size >= this.maxEntries && !this.entries.has(key)) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
    const expiresAt =
      options.ttlSeconds !== undefined && options.ttlSeconds !== null
        ? options.nowMonotonic + options.ttlSeconds
        : null;
    this.entries.set(key, { value: cloneNodeCacheValue(value), expiresAt });
  }
}

export class NodeCachePolicy {
  public readonly enabled: boolean;
  public readonly key_fn: ((state: Record<string, unknown>) => unknown) | null;
  public readonly ttl_seconds: number | null;
  public readonly backend: NodeCacheBackend | null;

  public constructor(
    options: {
      enabled?: boolean;
      keyFn?: ((state: Record<string, unknown>) => unknown) | null;
      ttlSeconds?: number | null;
      backend?: NodeCacheBackend | null;
    } = {},
  ) {
    if (options.ttlSeconds !== undefined && options.ttlSeconds !== null) {
      assertFiniteNumber("ttlSeconds", options.ttlSeconds, 0);
    }
    this.enabled = options.enabled ?? true;
    this.key_fn = options.keyFn ?? null;
    this.ttl_seconds = options.ttlSeconds ?? null;
    this.backend = options.backend ?? null;
    Object.freeze(this);
  }
}
