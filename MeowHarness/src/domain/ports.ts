/**
 * Deterministic environment ports (Clock, IdGen, Rng) and JCS-aligned canonical hashing.
 */

import crypto from "node:crypto";
import { performance } from "node:perf_hooks";

import { canonicalizeJcs } from "@meowai/core";

export interface ClockPort {
  nowUtc(): Date;
  monotonicSeconds(): number;
}

export interface IdGenPort {
  nextId(prefix?: string): string;
}

export interface RngPort {
  random(): number;
  randint(a: number, b: number): number;
}

export class SystemClock implements ClockPort {
  public nowUtc(): Date {
    return new Date();
  }

  public monotonicSeconds(): number {
    return performance.now() / 1000;
  }
}

export class FrozenClock implements ClockPort {
  private nowMs: number;
  private monotonic: number;

  public constructor(options: { initialUtc?: Date | null; initialMonotonic?: number } = {}) {
    const base = options.initialUtc ?? new Date("2026-12-18T00:00:00.000Z");
    this.nowMs = base.getTime();
    this.monotonic = options.initialMonotonic ?? 0.0;
  }

  public nowUtc(): Date {
    return new Date(this.nowMs);
  }

  public monotonicSeconds(): number {
    return this.monotonic;
  }

  public advance(seconds: number): Date {
    this.nowMs += Math.round(seconds * 1000);
    this.monotonic += seconds;
    return new Date(this.nowMs);
  }
}

export class Uuid4IdGen implements IdGenPort {
  public nextId(prefix = ""): string {
    const raw = crypto.randomUUID().replace(/-/g, "");
    return prefix ? `${prefix}_${raw}` : raw;
  }
}

export class SeededIdGen implements IdGenPort {
  private readonly ns: string;
  private n = 0;

  public constructor(namespace = "mh") {
    this.ns = namespace;
  }

  public nextId(prefix = ""): string {
    this.n += 1;
    const tok = `${this.ns}${String(this.n).padStart(6, "0")}`;
    return prefix ? `${prefix}_${tok}` : tok;
  }
}

export class SystemRng implements RngPort {
  public random(): number {
    return crypto.randomBytes(6).readUIntBE(0, 6) / 0x1000000000000;
  }

  public randint(a: number, b: number): number {
    return crypto.randomInt(a, b + 1);
  }
}

/**
 * Deterministic PRNG (Mulberry32) matching SeededRng semantics.
 */
export class SeededRng implements RngPort {
  private state: number;

  public constructor(seed = 42) {
    this.state = seed >>> 0;
  }

  public random(): number {
    this.state = (this.state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(this.state ^ (this.state >>> 15), 1 | this.state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  public randint(a: number, b: number): number {
    return a + Math.floor(this.random() * (b - a + 1));
  }
}

export class DeterministicEnv {
  public readonly clock: ClockPort;
  public readonly id_gen: IdGenPort;
  public readonly rng: RngPort;

  public constructor(
    options: { clock?: ClockPort; idGen?: IdGenPort; rng?: RngPort } = {},
  ) {
    this.clock = options.clock ?? new SystemClock();
    this.id_gen = options.idGen ?? new Uuid4IdGen();
    this.rng = options.rng ?? new SystemRng();
  }

  public static deterministic(
    options: { initialUtc?: Date | null; namespace?: string; seed?: number } = {},
  ): DeterministicEnv {
    return new DeterministicEnv({
      clock: new FrozenClock({ initialUtc: options.initialUtc ?? null }),
      idGen: new SeededIdGen(options.namespace ?? "mh"),
      rng: new SeededRng(options.seed ?? 42),
    });
  }
}

/**
 * RFC 8785 / JCS-aligned deterministic UTF-8 JSON encoding via `@meowai/core`.
 */
export function canonicalJsonBytes(payload: unknown): Buffer {
  return Buffer.from(canonicalizeJcs(payload), "utf8");
}

export function sha256Hex(payload: unknown): string {
  let data: Buffer;
  if (Buffer.isBuffer(payload)) {
    data = payload;
  } else if (typeof payload === "string") {
    data = Buffer.from(payload, "utf8");
  } else {
    data = canonicalJsonBytes(payload);
  }
  return crypto.createHash("sha256").update(data).digest("hex");
}
