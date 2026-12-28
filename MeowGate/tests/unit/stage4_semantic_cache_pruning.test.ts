/**
 * Stage 4 tests for MeowGate RestrictedSemanticCache expired-entry pruning
 * and configurable entity pattern.
 */

import { describe, expect, it } from "vitest";

import type { ClockPort } from "../../src/domain/ports.js";
import { RestrictedSemanticCache } from "../../src/engines/gateway/caching.js";

class ManualClock implements ClockPort {
  public now: number;

  public constructor(now = 0.0) {
    this.now = now;
  }

  public nowUtc(): Date {
    return new Date(this.now * 1000);
  }

  public monotonicSeconds(): number {
    return this.now;
  }
}

describe("Stage 4 MeowGate RestrictedSemanticCache Pruning & Custom Entity Pattern", () => {
  it("prunes expired entries on put() before capping and respects configurable entityPattern", () => {
    const clock = new ManualClock(10.0);
    const cache = new RestrictedSemanticCache({
      enabled: true,
      similarityThreshold: 0.8,
      maxEntries: 2,
      clock,
      entityPattern: /(?:router|switch|firewall)/,
    });
    expect(
      cache.put({
        tenantId: "t1",
        aclRoles: ["public"],
        dataVersion: "v1",
        query: "how to reset router",
        response: { ans: "router" },
        ttlSeconds: 5.0,
      }),
    ).toBe(true);
    expect(
      cache.put({
        tenantId: "t1",
        aclRoles: ["public"],
        dataVersion: "v1",
        query: "how to reset switch",
        response: { ans: "switch" },
        ttlSeconds: 50.0,
      }),
    ).toBe(true);

    // Distinct custom entity ("firewall" vs "router") must NOT collide
    const [miss] = cache.lookup({
      tenantId: "t1",
      aclRoles: ["public"],
      dataVersion: "v1",
      query: "how to reset firewall",
    });
    expect(miss).toBeNull();

    // Advance past router TTL (10+5=15) -> put() evicts expired router, keeping fresh switch!
    clock.now = 20.0;
    expect(
      cache.put({
        tenantId: "t1",
        aclRoles: ["public"],
        dataVersion: "v1",
        query: "how to reset firewall",
        response: { ans: "firewall" },
        ttlSeconds: 50.0,
      }),
    ).toBe(true);

    const [hitSwitch] = cache.lookup({
      tenantId: "t1",
      aclRoles: ["public"],
      dataVersion: "v1",
      query: "how to reset switch",
    });
    expect(hitSwitch).toEqual({ ans: "switch" });
  });
});
