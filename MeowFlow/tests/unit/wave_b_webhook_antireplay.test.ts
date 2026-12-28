/**
 * Wave B (B-06) Tests: Webhook HMAC ±300s Anti-Replay Window & Persistent SQLite/Redis Dedup.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import {
  type AsyncRedisSetNxLike,
  FrozenClock,
  PolicyDeniedError,
  type SyncRedisSetNxLike,
  WebhookHmacVerifier,
} from "../../src/index.js";

describe("Wave B (B-06) Webhook HMAC anti-replay & persistent dedup", () => {
  it("enforces ±300s timestamp window and SQLite restart-surviving dedup", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-wb-"));
    const dbPath = path.join(tmpDir, "webhook_dedup.db");
    const baseTime = new Date("2026-06-01T12:00:00Z");
    const clock = new FrozenClock({ initialUtc: baseTime });
    const nowTs = Math.floor(baseTime.getTime() / 1000);

    try {
      const verifier1 = new WebhookHmacVerifier({
        secret: "webhook-prod-signing-secret-0123456789",
        maxAgeSeconds: 300,
        clock,
        requireTimestamp: true,
        sqlitePath: dbPath,
      });
      const body = Buffer.from('{"event":"order.updated","id":"ord_42"}');
      const sig = verifier1.sign(body, { timestamp: nowTs, turnId: "turn_1", callId: "call_1" });

      expect(
        verifier1.verifyAndDedup({
          rawBody: body,
          signatureHex: sig,
          turnId: "turn_1",
          callId: "call_1",
          timestamp: nowTs,
        }),
      ).toBe(true);
      expect(
        verifier1.verifyAndDedup({
          rawBody: body,
          signatureHex: sig,
          turnId: "turn_1",
          callId: "call_1",
          timestamp: nowTs,
        }),
      ).toBe(false);
      verifier1.close();

      const verifier2 = new WebhookHmacVerifier({
        secret: "webhook-prod-signing-secret-0123456789",
        maxAgeSeconds: 300,
        clock,
        requireTimestamp: true,
        sqlitePath: dbPath,
      });
      try {
        expect(
          verifier2.verifyAndDedup({
            rawBody: body,
            signatureHex: sig,
            turnId: "turn_1",
            callId: "call_1",
            timestamp: nowTs,
          }),
        ).toBe(false);

        let missingErr: unknown;
        try {
          verifier2.verifyAndDedup({
            rawBody: body,
            signatureHex: verifier2.sign(body),
            turnId: "turn_2",
            callId: "call_2",
            timestamp: null,
          });
        } catch (err) {
          missingErr = err;
        }
        expect(missingErr).toBeInstanceOf(PolicyDeniedError);
        expect((missingErr as PolicyDeniedError).error_code).toBe("WEBHOOK_TIMESTAMP_MISSING");

        const oldTs = nowTs - 301;
        let oldErr: unknown;
        try {
          verifier2.verifyAndDedup({
            rawBody: body,
            signatureHex: verifier2.sign(body, { timestamp: oldTs }),
            turnId: "turn_3",
            callId: "call_3",
            timestamp: oldTs,
          });
        } catch (err) {
          oldErr = err;
        }
        expect(oldErr).toBeInstanceOf(PolicyDeniedError);
        expect((oldErr as PolicyDeniedError).error_code).toBe("WEBHOOK_TIMESTAMP_EXPIRED");

        const futureTs = nowTs + 305;
        let futureErr: unknown;
        try {
          verifier2.verifyAndDedup({
            rawBody: body,
            signatureHex: verifier2.sign(body, { timestamp: futureTs }),
            turnId: "turn_4",
            callId: "call_4",
            timestamp: futureTs,
          });
        } catch (err) {
          futureErr = err;
        }
        expect(futureErr).toBeInstanceOf(PolicyDeniedError);
        expect((futureErr as PolicyDeniedError).error_code).toBe("WEBHOOK_TIMESTAMP_EXPIRED");

        let tamperErr: unknown;
        try {
          verifier2.verifyAndDedup({
            rawBody: body,
            signatureHex: sig,
            turnId: "turn_5",
            callId: "call_5",
            timestamp: nowTs + 5,
          });
        } catch (err) {
          tamperErr = err;
        }
        expect(tamperErr).toBeInstanceOf(PolicyDeniedError);
        expect((tamperErr as PolicyDeniedError).error_code).toBe("WEBHOOK_HMAC_INVALID");
      } finally {
        verifier2.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("supports atomic Redis SET NX EX deduplication", () => {
    const store = new Map<string, [string, number]>();
    const fakeRedis: SyncRedisSetNxLike = {
      set(key, value, opts) {
        if (opts.nx && store.has(key)) return false;
        store.set(key, [value, opts.ex]);
        return true;
      },
    };
    const baseTime = new Date("2026-06-01T12:00:00Z");
    const nowTs = Math.floor(baseTime.getTime() / 1000);
    const verifier = new WebhookHmacVerifier({
      secret: "webhook-redis-secret-1234567890",
      clock: new FrozenClock({ initialUtc: baseTime }),
      redisClient: fakeRedis,
    });
    const body = Buffer.from('{"ok":true}');
    const sig = verifier.sign(body, { timestamp: nowTs, turnId: "t1", callId: "c1" });
    expect(
      verifier.verifyAndDedup({
        rawBody: body,
        signatureHex: sig,
        turnId: "t1",
        callId: "c1",
        timestamp: nowTs,
      }),
    ).toBe(true);
    expect(
      verifier.verifyAndDedup({
        rawBody: body,
        signatureHex: sig,
        turnId: "t1",
        callId: "c1",
        timestamp: nowTs,
      }),
    ).toBe(false);
  });

  it("supports verifyAndDedupAsync with ioredis-style SET EX NX and fails closed on Promise in sync verifyAndDedup", async () => {
    const store = new Map<string, [string, number]>();
    const recordedCalls: Array<[string, string, string, number, string]> = [];
    const fakeIoRedis: AsyncRedisSetNxLike = {
      async set(key, value, exFlag, ttlSeconds, nxFlag) {
        recordedCalls.push([key, value, exFlag, ttlSeconds, nxFlag]);
        if (nxFlag === "NX" && store.has(key)) return null;
        store.set(key, [value, ttlSeconds]);
        return "OK";
      },
    };
    const baseTime = new Date("2026-06-01T12:00:00Z");
    const nowTs = Math.floor(baseTime.getTime() / 1000);
    const verifier = new WebhookHmacVerifier({
      secret: "webhook-async-redis-secret-1234567890",
      clock: new FrozenClock({ initialUtc: baseTime }),
      redisClient: fakeIoRedis,
      dedupTtlSeconds: 600,
    });
    const body = Buffer.from('{"event":"payment.settled"}');
    const sig = verifier.sign(body, { timestamp: nowTs, turnId: "turn_async", callId: "call_async" });

    // Async path awaits ioredis SET key "1" "EX" ttl "NX"
    expect(
      await verifier.verifyAndDedupAsync({
        rawBody: body,
        signatureHex: sig,
        turnId: "turn_async",
        callId: "call_async",
        timestamp: nowTs,
      }),
    ).toBe(true);
    expect(
      await verifier.verifyAndDedupAsync({
        rawBody: body,
        signatureHex: sig,
        turnId: "turn_async",
        callId: "call_async",
        timestamp: nowTs,
      }),
    ).toBe(false);
    expect(recordedCalls[0]).toEqual([
      "meowflow:webhook:dedup:10:turn_async:10:call_async",
      "1",
      "EX",
      600,
      "NX",
    ]);

    // Sync verifyAndDedup MUST fail closed instead of Boolean(Promise) === true
    expect(() =>
      verifier.verifyAndDedup({
        rawBody: body,
        signatureHex: sig,
        turnId: "turn_async",
        callId: "call_async",
        timestamp: nowTs,
      }),
    ).toThrow(/ASYNC_REDIS_CLIENT_REQUIRES_verifyAndDedupAsync/);

    // Options-object async Redis client returning Promise.resolve(null) also fails closed in sync path
    const asyncOptsRedis: AsyncRedisSetNxLike = {
      async set(_key: string, _value: string, _opts: { nx: boolean; ex: number }) {
        return null;
      },
    };
    const optsVerifier = new WebhookHmacVerifier({
      secret: "webhook-async-redis-secret-1234567890",
      clock: new FrozenClock({ initialUtc: baseTime }),
      redisClient: asyncOptsRedis,
    });
    const optSig = optsVerifier.sign(body, { timestamp: nowTs, turnId: "t_opt", callId: "c_opt" });
    expect(() =>
      optsVerifier.verifyAndDedup({
        rawBody: body,
        signatureHex: optSig,
        turnId: "t_opt",
        callId: "c_opt",
        timestamp: nowTs,
      }),
    ).toThrow(/ASYNC_REDIS_CLIENT_REQUIRES_verifyAndDedupAsync/);
    expect(
      await optsVerifier.verifyAndDedupAsync({
        rawBody: body,
        signatureHex: optSig,
        turnId: "t_opt",
        callId: "c_opt",
        timestamp: nowTs,
      }),
    ).toBe(false);

    // verifyAndDedupAsync fallback to memory when no Redis/SQLite configured
    const memVerifier = new WebhookHmacVerifier({
      secret: "webhook-mem-secret-1234567890",
      clock: new FrozenClock({ initialUtc: baseTime }),
    });
    const memSig = memVerifier.sign(body, { timestamp: nowTs, turnId: "m1", callId: "c1" });
    expect(
      await memVerifier.verifyAndDedupAsync({
        rawBody: body,
        signatureHex: memSig,
        turnId: "m1",
        callId: "c1",
        timestamp: nowTs,
      }),
    ).toBe(true);
    expect(
      await memVerifier.verifyAndDedupAsync({
        rawBody: body,
        signatureHex: memSig,
        turnId: "m1",
        callId: "c1",
        timestamp: nowTs,
      }),
    ).toBe(false);
  });
});
