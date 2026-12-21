/**
 * Deterministic replay-safe environment ports (Clock, IdGen, Rng) and canonical hashing.
 */

import crypto from "node:crypto";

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
    return Number(process.hrtime.bigint()) / 1e9;
  }
}

export class FrozenClock implements ClockPort {
  private nowMs: number;
  private mono: number;

  public constructor(options: { initialUtc?: Date; initialMonotonic?: number } = {}) {
    this.nowMs = (options.initialUtc ?? new Date("2026-12-17T12:00:00.000Z")).getTime();
    this.mono = options.initialMonotonic ?? 0.0;
  }

  public nowUtc(): Date {
    return new Date(this.nowMs);
  }

  public monotonicSeconds(): number {
    return this.mono;
  }

  public advance(seconds: number): Date {
    this.nowMs += seconds * 1000;
    this.mono += seconds;
    return this.nowUtc();
  }
}

export class Uuid4IdGen implements IdGenPort {
  public nextId(prefix = ""): string {
    const raw = crypto.randomUUID().replace(/-/g, "");
    return prefix ? `${prefix}_${raw}` : raw;
  }
}

export class SeededIdGen implements IdGenPort {
  private readonly namespace: string;
  private counter = 0;

  public constructor(namespace = "det") {
    this.namespace = namespace;
  }

  public nextId(prefix = ""): string {
    this.counter += 1;
    const token = `${this.namespace}${String(this.counter).padStart(6, "0")}`;
    return prefix ? `${prefix}_${token}` : token;
  }
}

export class SystemRng implements RngPort {
  public random(): number {
    return crypto.randomBytes(6).readUIntBE(0, 6) / 0x1_0000_0000_0000;
  }

  public randint(a: number, b: number): number {
    if (b < a) throw new RangeError("b must be >= a");
    return crypto.randomInt(a, b + 1);
  }
}

export class SeededRng implements RngPort {
  private state: number;

  public constructor(seed = 42) {
    this.state = (seed >>> 0) || 1;
  }

  public random(): number {
    this.state = (this.state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(this.state ^ (this.state >>> 15), 1 | this.state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  public randint(a: number, b: number): number {
    if (b < a) throw new RangeError("b must be >= a");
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
    options: { initialUtc?: Date; namespace?: string; seed?: number } = {},
  ): DeterministicEnv {
    return new DeterministicEnv({
      clock: new FrozenClock({ initialUtc: options.initialUtc }),
      idGen: new SeededIdGen(options.namespace ?? "det"),
      rng: new SeededRng(options.seed ?? 42),
    });
  }
}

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
