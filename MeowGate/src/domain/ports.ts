/**
 * Zero-framework deterministic ports: clock, RNG, ID generator, JCS canonical JSON & constant-time HMAC.
 */

import crypto from "node:crypto";

import { canonicalizeJcs, timingSafeEqualStr } from "@meowai/core";

export interface ClockPort {
  nowUtc(): Date;
  monotonicSeconds(): number;
}

export interface RngPort {
  random(): number;
  shuffle<T>(items: T[]): void;
}

export interface IdGeneratorPort {
  nextId(prefix?: string): string;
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

  public constructor(options: { initial?: Date; mono?: number } = {}) {
    this.nowMs = (options.initial ?? new Date("2026-12-18T00:00:00.000Z")).getTime();
    this.mono = options.mono ?? 0.0;
  }

  public advance(seconds: number): void {
    this.mono += seconds;
    this.nowMs += seconds * 1000;
  }

  public nowUtc(): Date {
    return new Date(this.nowMs);
  }

  public monotonicSeconds(): number {
    return this.mono;
  }
}

export class SystemRng implements RngPort {
  public random(): number {
    return Math.random();
  }

  public shuffle<T>(items: T[]): void {
    for (let i = items.length - 1; i > 0; i -= 1) {
      const j = Math.floor(Math.random() * (i + 1));
      const tmp = items[i]!;
      items[i] = items[j]!;
      items[j] = tmp;
    }
  }
}

export class SeededRng implements RngPort {
  private state: number;

  public constructor(seed = 42) {
    this.state = (seed >>> 0) || 1;
  }

  public random(): number {
    // Deterministic Mulberry32 PRNG
    this.state = (this.state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(this.state ^ (this.state >>> 15), 1 | this.state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  public shuffle<T>(items: T[]): void {
    for (let i = items.length - 1; i > 0; i -= 1) {
      const j = Math.floor(this.random() * (i + 1));
      const tmp = items[i]!;
      items[i] = items[j]!;
      items[j] = tmp;
    }
  }
}

export class UuidGenerator implements IdGeneratorPort {
  public nextId(prefix = "mg"): string {
    return `${prefix}_${crypto.randomBytes(6).toString("hex")}`;
  }
}

export class SequentialIdGenerator implements IdGeneratorPort {
  private readonly ns: string;
  private seq = 0;

  public constructor(namespace = "mg") {
    this.ns = namespace;
  }

  public nextId(prefix = "mg"): string {
    this.seq += 1;
    return `${prefix}_${this.ns}${String(this.seq).padStart(6, "0")}`;
  }
}

export class DeterministicEnv {
  public readonly clock: ClockPort;
  public readonly rng: RngPort;
  public readonly id_gen: IdGeneratorPort;

  public constructor(options: { clock: ClockPort; rng: RngPort; idGen: IdGeneratorPort }) {
    this.clock = options.clock;
    this.rng = options.rng;
    this.id_gen = options.idGen;
  }

  public static live(): DeterministicEnv {
    return new DeterministicEnv({
      clock: new SystemClock(),
      rng: new SystemRng(),
      idGen: new UuidGenerator(),
    });
  }

  public static deterministic(options: { namespace?: string; seed?: number } = {}): DeterministicEnv {
    return new DeterministicEnv({
      clock: new FrozenClock(),
      rng: new SeededRng(options.seed ?? 42),
      idGen: new SequentialIdGenerator(options.namespace ?? "mg"),
    });
  }
}

export function canonicalJsonBytes(obj: unknown): Buffer {
  return Buffer.from(canonicalizeJcs(obj), "utf8");
}

export function sha256Hex(payload: unknown): string {
  let data: Buffer | Uint8Array;
  if (Buffer.isBuffer(payload) || payload instanceof Uint8Array) {
    data = payload;
  } else if (typeof payload === "string") {
    data = Buffer.from(payload, "utf8");
  } else {
    data = canonicalJsonBytes(payload);
  }
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function hmacSha256Hex(secret: Buffer | string, payload: Buffer | string): string {
  const key = typeof secret === "string" ? Buffer.from(secret, "utf8") : secret;
  const data = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
  return crypto.createHmac("sha256", key).update(data).digest("hex");
}

export function safeHmacCompare(expectedHex: string, actualHex: string): boolean {
  return timingSafeEqualStr(expectedHex, actualHex);
}
