/**
 * Stage 3 Model Resilience: Three-Layer Rate Limiting (Pre-Reserve TPM), Safe Retry & 3s Coalescing.
 */

import crypto from "node:crypto";
import { AtomicBoundedRateLimiter } from "@meowai/core";

export interface TpmReservation {
  readonly reservation_id: string;
  readonly bucket_key: string;
  readonly reserved_tokens: number;
  readonly created_at_ms: number;
}

export class PreReserveTpmBucket {
  public readonly default_tpm_limit: number;
  public readonly window_ms: number;
  private readonly _events = new Map<string, Array<{ ts: number; tokens: number }>>();
  private readonly _reservations = new Map<string, TpmReservation>();

  public constructor(options: { default_tpm_limit?: number; window_seconds?: number } = {}) {
    this.default_tpm_limit = Math.max(1, Math.floor(options.default_tpm_limit ?? 120_000));
    this.window_ms = Math.max(1000, Math.floor((options.window_seconds ?? 60.0) * 1000));
  }

  private _prune(arr: Array<{ ts: number; tokens: number }>, nowMs: number): number {
    const cutoff = nowMs - this.window_ms;
    while (arr.length > 0 && (arr[0]?.ts ?? 0) <= cutoff) {
      arr.shift();
    }
    return arr.reduce((acc, item) => acc + item.tokens, 0);
  }

  public preReserve(input: {
    bucket_key: string;
    estimated_input_tokens: number;
    max_output_tokens: number;
    tpm_limit?: number | null;
    now_ms?: number;
  }): { allowed: boolean; reservation: TpmReservation | null; remaining: number } {
    const limit = Math.max(1, Math.floor(input.tpm_limit ?? this.default_tpm_limit));
    const worst = Math.max(
      1,
      Math.max(0, Math.floor(input.estimated_input_tokens)) +
        Math.max(0, Math.floor(input.max_output_tokens)),
    );
    const now = input.now_ms ?? Date.now();
    let arr = this._events.get(input.bucket_key);
    if (!arr) {
      arr = [];
      this._events.set(input.bucket_key, arr);
    }
    const used = this._prune(arr, now);
    if (used + worst > limit) {
      return { allowed: false, reservation: null, remaining: Math.max(0, limit - used) };
    }
    arr.push({ ts: now, tokens: worst });
    const rsv: TpmReservation = Object.freeze({
      reservation_id: `tpm_${crypto.randomBytes(5).toString("hex")}`,
      bucket_key: input.bucket_key,
      reserved_tokens: worst,
      created_at_ms: now,
    });
    this._reservations.set(rsv.reservation_id, rsv);
    return { allowed: true, reservation: rsv, remaining: Math.max(0, limit - (used + worst)) };
  }

  public reconcileActualUsage(
    reservationId: string,
    options: { actual_total_tokens: number; now_ms?: number },
  ): number {
    const rsv = this._reservations.get(reservationId);
    if (!rsv) return 0;
    this._reservations.delete(reservationId);
    const now = options.now_ms ?? Date.now();
    const actual = Math.max(0, Math.floor(options.actual_total_tokens));
    const delta = actual - rsv.reserved_tokens;
    let arr = this._events.get(rsv.bucket_key);
    if (!arr) {
      arr = [];
      this._events.set(rsv.bucket_key, arr);
    }
    arr.push({ ts: now, tokens: delta });
    this._prune(arr, now);
    return -delta;
  }

  public lockFailClosed(reservationId: string): void {
    this._reservations.delete(reservationId);
  }

  public currentUsedTokens(bucketKey: string, nowMs = Date.now()): number {
    const arr = this._events.get(bucketKey);
    if (!arr) return 0;
    return Math.max(0, this._prune(arr, nowMs));
  }
}

export interface GlobalLoadSnapshot {
  readonly system_load_ratio?: number;
  readonly p99_latency_ms?: number;
  readonly gpu_vram_ratio?: number;
  readonly error_budget_remaining?: number;
}

export interface ThreeLayerLimitVerdict {
  readonly allowed: boolean;
  readonly layer_blocked: string | null;
  readonly reason: string;
  readonly tpm_reservation: TpmReservation | null;
  readonly retry_after_seconds: number;
}

export class ThreeLayerRateLimiter {
  public readonly tenant_rpm: AtomicBoundedRateLimiter;
  public readonly tenant_tpm: PreReserveTpmBucket;
  public readonly ip_rpm: AtomicBoundedRateLimiter;
  private readonly _gpuLimit: number;
  private readonly _p99Limit: number;
  private readonly _loadLimit: number;

  public constructor(
    options: {
      default_tenant_rpm?: number;
      default_tenant_tpm?: number;
      default_ip_rpm?: number;
      global_gpu_vram_limit?: number;
      global_p99_ms_limit?: number;
      global_load_limit?: number;
    } = {},
  ) {
    this.tenant_rpm = new AtomicBoundedRateLimiter({
      maxRequestsPerMinute: options.default_tenant_rpm ?? 120,
    });
    this.tenant_tpm = new PreReserveTpmBucket({
      default_tpm_limit: options.default_tenant_tpm ?? 120_000,
    });
    this.ip_rpm = new AtomicBoundedRateLimiter({
      maxRequestsPerMinute: options.default_ip_rpm ?? 240,
    });
    this._gpuLimit = options.global_gpu_vram_limit ?? 0.9;
    this._p99Limit = options.global_p99_ms_limit ?? 5000.0;
    this._loadLimit = options.global_load_limit ?? 0.9;
  }

  public admit(input: {
    tenant_key: string;
    client_ip: string;
    estimated_input_tokens: number;
    max_output_tokens: number;
    tpm_limit?: number | null;
    priority?: "vip" | "standard" | "batch";
    global_load?: GlobalLoadSnapshot;
  }): ThreeLayerLimitVerdict {
    const load = input.global_load ?? {};
    const overloaded =
      (load.gpu_vram_ratio ?? 0.4) >= this._gpuLimit ||
      (load.p99_latency_ms ?? 400) >= this._p99Limit ||
      (load.system_load_ratio ?? 0.2) >= this._loadLimit ||
      (load.error_budget_remaining ?? 1.0) <= 0.05;
    if (overloaded && (input.priority ?? "standard") !== "vip") {
      return Object.freeze({
        allowed: false,
        layer_blocked: "global_adaptive",
        reason: "GLOBAL_ADAPTIVE_SHEDDING_OVERLOADED",
        tpm_reservation: null,
        retry_after_seconds: 2.0,
      });
    }

    const ipV = this.ip_rpm.checkAndConsume(input.client_ip);
    if (!ipV.allowed) {
      return Object.freeze({
        allowed: false,
        layer_blocked: "ip",
        reason: `IP_RATE_LIMITED:${ipV.reason}`,
        tpm_reservation: null,
        retry_after_seconds: ipV.retry_after_seconds,
      });
    }

    const rpmV = this.tenant_rpm.checkAndConsume(input.tenant_key);
    if (!rpmV.allowed) {
      return Object.freeze({
        allowed: false,
        layer_blocked: "tenant_rpm",
        reason: `TENANT_RPM_LIMITED:${rpmV.reason}`,
        tpm_reservation: null,
        retry_after_seconds: rpmV.retry_after_seconds,
      });
    }

    const tpm = this.tenant_tpm.preReserve({
      bucket_key: input.tenant_key,
      estimated_input_tokens: input.estimated_input_tokens,
      max_output_tokens: input.max_output_tokens,
      tpm_limit: input.tpm_limit,
    });
    if (!tpm.allowed || !tpm.reservation) {
      return Object.freeze({
        allowed: false,
        layer_blocked: "tenant_tpm",
        reason: "TENANT_TPM_PRE_RESERVE_EXCEEDED",
        tpm_reservation: null,
        retry_after_seconds: 5.0,
      });
    }

    return Object.freeze({
      allowed: true,
      layer_blocked: null,
      reason: "OK",
      tpm_reservation: tpm.reservation,
      retry_after_seconds: 0,
    });
  }
}

export const RETRYABLE_HTTP_STATUSES: ReadonlySet<number> = new Set([
  408, 429, 500, 502, 503, 504, 529,
]);
export const NON_RETRYABLE_HTTP_STATUSES: ReadonlySet<number> = new Set([
  400, 401, 403, 404, 422,
]);

export class RetryableModelError extends Error {
  public readonly status_code: number | null;
  public readonly retry_after_seconds: number | null;
  public readonly stop_reason: string | null;

  public constructor(
    message: string,
    options: {
      status_code?: number | null;
      retry_after_seconds?: number | null;
      stop_reason?: string | null;
    } = {},
  ) {
    super(message);
    this.name = "RetryableModelError";
    this.status_code = options.status_code ?? null;
    this.retry_after_seconds = options.retry_after_seconds ?? null;
    this.stop_reason = options.stop_reason ?? null;
  }
}

export class SafeModelRetryExecutor {
  public readonly max_attempts: number;
  public readonly base_delay_s: number;
  public readonly max_delay_s: number;
  private readonly _sleep: (s: number) => Promise<void>;

  public constructor(
    options: {
      max_attempts?: number;
      base_delay_s?: number;
      max_delay_s?: number;
      sleep_fn?: (s: number) => Promise<void>;
    } = {},
  ) {
    this.max_attempts = Math.max(1, Math.floor(options.max_attempts ?? 3));
    this.base_delay_s = Math.max(0, options.base_delay_s ?? 0.2);
    this.max_delay_s = Math.max(this.base_delay_s, options.max_delay_s ?? 8.0);
    this._sleep =
      options.sleep_fn ??
      ((s: number) => new Promise<void>((resolve) => setTimeout(resolve, Math.floor(s * 1000))));
  }

  public computeDelay(attempt: number, retryAfterSeconds?: number | null): number {
    if (retryAfterSeconds !== undefined && retryAfterSeconds !== null && retryAfterSeconds > 0) {
      return Math.min(this.max_delay_s, retryAfterSeconds);
    }
    const cap = Math.min(this.max_delay_s, this.base_delay_s * 2 ** attempt);
    return Number((Math.random() * cap).toFixed(4));
  }

  public async execute<T>(
    fn: (attempt: number) => Promise<T>,
    options: { has_write_side_effects?: boolean; idempotency_key?: string | null } = {},
  ): Promise<{ result: T; attempts: number; delays: number[] }> {
    const delays: number[] = [];
    for (let attempt = 0; attempt < this.max_attempts; attempt += 1) {
      try {
        const result = await fn(attempt);
        return { result, attempts: attempt + 1, delays };
      } catch (err) {
        if (!(err instanceof RetryableModelError)) throw err;
        if (err.stop_reason === "refusal") throw err;
        if (err.status_code !== null && NON_RETRYABLE_HTTP_STATUSES.has(err.status_code)) {
          throw err;
        }
        if (err.status_code === null || !RETRYABLE_HTTP_STATUSES.has(err.status_code)) {
          throw err;
        }
        if (
          options.has_write_side_effects &&
          !(options.idempotency_key && options.idempotency_key.trim())
        ) {
          throw new Error("RETRY_FORBIDDEN_WRITE_WITHOUT_IDEMPOTENCY_KEY");
        }
        if (attempt + 1 >= this.max_attempts) throw err;
        const waitS = this.computeDelay(attempt, err.retry_after_seconds);
        delays.push(waitS);
        if (waitS > 0) await this._sleep(waitS);
      }
    }
    throw new Error("RETRY_EXHAUSTED");
  }
}

export class ShortWindowRequestCoalescer {
  public readonly window_ms: number;
  public coalesced_hits = 0;
  private readonly _inflight = new Map<string, Promise<unknown>>();
  private readonly _recent = new Map<string, { ts: number; value: unknown }>();

  public constructor(options: { window_seconds?: number } = {}) {
    this.window_ms = Math.max(50, Math.floor((options.window_seconds ?? 3.0) * 1000));
  }

  public static buildKey(input: {
    tenant_id: string;
    model_id: string;
    normalized_prompt: string;
  }): string {
    const norm = input.normalized_prompt.trim().toLowerCase().replace(/\s+/g, " ");
    const digest = crypto
      .createHash("sha256")
      .update(`${input.tenant_id}|${input.model_id}|${norm}`, "utf8")
      .digest("hex")
      .slice(0, 24);
    return `coal_${digest}`;
  }

  public async execute<T>(input: {
    tenant_id: string;
    model_id: string;
    prompt: string;
    factory: () => Promise<T>;
    is_realtime?: boolean;
    has_write_side_effects?: boolean;
    now_ms?: number;
  }): Promise<{ value: T; coalesced: boolean }> {
    if (input.is_realtime || input.has_write_side_effects) {
      return { value: await input.factory(), coalesced: false };
    }
    const key = ShortWindowRequestCoalescer.buildKey({
      tenant_id: input.tenant_id,
      model_id: input.model_id,
      normalized_prompt: input.prompt,
    });
    const now = input.now_ms ?? Date.now();
    const recent = this._recent.get(key);
    if (recent && now - recent.ts <= this.window_ms) {
      this.coalesced_hits += 1;
      return { value: structuredClone(recent.value) as T, coalesced: true };
    }

    const inflight = this._inflight.get(key);
    if (inflight) {
      this.coalesced_hits += 1;
      return { value: structuredClone(await inflight) as T, coalesced: true };
    }

    const p = (async () => {
      const val = await input.factory();
      this._recent.set(key, { ts: Date.now(), value: structuredClone(val) });
      return val;
    })();
    this._inflight.set(key, p);
    try {
      const val = await p;
      return { value: structuredClone(val), coalesced: false };
    } finally {
      if (this._inflight.get(key) === p) {
        this._inflight.delete(key);
      }
    }
  }
}
