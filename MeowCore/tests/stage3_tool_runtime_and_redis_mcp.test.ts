import { describe, expect, it } from "vitest";

import {
  type AsyncRedisKvClient,
  type AsyncRedisStreamClient,
  RedisMcpEventStore,
  RedisMcpSessionStore,
  SideEffectTier,
  SkillParseError,
  ToolRegistry,
  createToolRuntime,
  decodeCursor,
  encodeCursor,
  parseSkillMarkdown,
} from "../src/index.js";

describe("Stage 3 MeowCore ToolRuntime DI, scoped cursors, tenant breakers & Redis MCP stores", () => {
  it("injects ToolRuntime and isolates circuit breakers per tenant", async () => {
    const reg = new ToolRegistry({ failureThreshold: 2, cooldownSeconds: 300 });
    reg.defineTool(
      {
        name: "fetch_account",
        description: "Fetch account",
        tier: SideEffectTier.L0_READ,
        input_schema: {
          type: "object",
          properties: { account_id: { type: "string" } },
          required: ["account_id"],
          additionalProperties: false,
        },
      },
      async (args, runtime) => {
        if (runtime?.tenant_id === "tenant_bad") {
          throw new Error("downstream 503");
        }
        return {
          tenant: runtime?.tenant_id,
          user: runtime?.user_id,
          account: args["account_id"],
          db: runtime?.deps,
        };
      },
    );

    const rtGood = createToolRuntime({
      tenant_id: "tenant_good",
      user_id: "u1",
      scopes: ["read"],
      deps: "pool_good",
    });
    const rtBad = createToolRuntime({ tenant_id: "tenant_bad", user_id: "u2", scopes: ["read"] });

    const ok = await reg.dispatch("fetch_account", { account_id: "acc_1" }, { runtime: rtGood });
    expect(ok.ok).toBe(true);
    expect(ok.data).toEqual({
      tenant: "tenant_good",
      user: "u1",
      account: "acc_1",
      db: "pool_good",
    });

    const f1 = await reg.dispatch("fetch_account", { account_id: "acc_1" }, { runtime: rtBad });
    const f2 = await reg.dispatch("fetch_account", { account_id: "acc_1" }, { runtime: rtBad });
    const f3 = await reg.dispatch("fetch_account", { account_id: "acc_1" }, { runtime: rtBad });
    expect(f1.error_code).toBe("TOOL_RUNTIME_ERROR");
    expect(f2.error_code).toBe("TOOL_RUNTIME_ERROR");
    expect(f3.error_code).toBe("CIRCUIT_OPEN");

    const stillOk = await reg.dispatch("fetch_account", { account_id: "acc_2" }, { runtime: rtGood });
    expect(stillOk.ok).toBe(true);
  });

  it("bounds executeBatch concurrency and enforces scoped cursors", async () => {
    let active = 0;
    let peak = 0;
    const reg = new ToolRegistry();
    reg.defineTool(
      {
        name: "slow_read",
        description: "Slow read",
        tier: SideEffectTier.L0_READ,
        parallel_safe: true,
        input_schema: {
          type: "object",
          properties: { idx: { type: "integer" } },
          required: ["idx"],
          additionalProperties: false,
        },
      },
      async (args) => {
        active += 1;
        peak = Math.max(peak, active);
        await new Promise((r) => setTimeout(r, 20));
        active -= 1;
        return { idx: args["idx"] };
      },
    );

    const outs = await reg.executeBatch(
      Array.from({ length: 6 }, (_, i) => ["slow_read", { idx: i }] as const),
      { parallelReads: true, maxConcurrency: 2 },
    );
    expect(outs.length).toBe(6);
    expect(outs.every((o) => o.ok)).toBe(true);
    expect(peak).toBeLessThanOrEqual(2);

    const c = encodeCursor(40, { scopeKey: "search_items:q=alpha" });
    expect(decodeCursor(c, { scopeKey: "search_items:q=alpha" })).toBe(40);
    expect(() => decodeCursor(c, { scopeKey: "search_items:q=beta" })).toThrow(/mismatch/);
    expect(() => decodeCursor("40", { scopeKey: "search_items:q=alpha" })).toThrow(/Unscoped/);
    expect(decodeCursor(encodeCursor(15))).toBe(15);
  });

  it("allows quoted symbols in SKILL.md frontmatter while blocking real YAML alias bombs", () => {
    const safeMd = [
      "---",
      "name: cpp-audit",
      'description: "USE FOR: C++ & *pointer diagnostics. DO NOT USE FOR: Python."',
      "---",
      "Inspect pointer lifetimes carefully.",
    ].join("\n");
    const doc = parseSkillMarkdown(safeMd, { requireScopeMarkers: true });
    expect(doc.name).toBe("cpp-audit");
    expect(doc.has_anti_hijack_bounds).toBe(true);

    const bombMd = [
      "---",
      "name: bad-skill",
      "anchor: &bomb [a, b, c]",
      "alias: *bomb",
      "description: boom",
      "---",
      "body",
    ].join("\n");
    expect(() => parseSkillMarkdown(bombMd)).toThrow(SkillParseError);
  });

  it("supports RedisMcpEventStore and RedisMcpSessionStore for multi-pod resumability", async () => {
    const streams = new Map<string, Array<readonly [string, Record<string, string>]>>();
    const kv = new Map<string, string>();
    const ttls = new Map<string, number>();

    const fakeRedis: AsyncRedisStreamClient & AsyncRedisKvClient = {
      async xadd(key, fields, opts) {
        const buf = streams.get(key) ?? [];
        const eid = `1700000000-${buf.length + 1}`;
        buf.push([eid, { ...fields }]);
        if (opts?.maxlen && buf.length > opts.maxlen) {
          buf.splice(0, buf.length - opts.maxlen);
        }
        streams.set(key, buf);
        return eid;
      },
      async xrange(key, min, _max, opts) {
        const buf = streams.get(key) ?? [];
        let res = buf;
        if (min.startsWith("(")) {
          const after = min.slice(1);
          const idx = buf.findIndex(([eid]) => eid === after);
          res = idx >= 0 ? buf.slice(idx + 1) : buf;
        }
        return opts?.count ? res.slice(0, opts.count) : res;
      },
      async expire(key, ttlSeconds) {
        ttls.set(key, ttlSeconds);
        return true;
      },
      async set(key, value, opts) {
        kv.set(key, value);
        if (opts?.ex) ttls.set(key, opts.ex);
        return true;
      },
      async get(key) {
        return kv.get(key) ?? null;
      },
      async del(...keys) {
        for (const k of keys) kv.delete(k);
        return keys.length;
      },
    };

    const evStore = new RedisMcpEventStore(fakeRedis, { ttlSeconds: 600 });
    const e1 = await evStore.appendEvent("sess_1", { step: 1 });
    const e2 = await evStore.appendEvent("sess_1", { step: 2 });
    const e3 = await evStore.appendEvent("sess_1", { step: 3 });
    const replayed = await evStore.replayAfter("sess_1", e1.event_id);
    expect(replayed.map((r) => r.event_id)).toEqual([e2.event_id, e3.event_id]);
    expect(ttls.get("meow:mcp:events:sess_1")).toBe(600);

    const sessStore = new RedisMcpSessionStore(fakeRedis, { ttlSeconds: 900 });
    await sessStore.saveSession("sess_1", { tenant_id: "t1", cursor: e3.event_id });
    expect(await sessStore.loadSession("sess_1")).toEqual({ tenant_id: "t1", cursor: e3.event_id });
    await sessStore.deleteSession("sess_1");
    expect(await sessStore.loadSession("sess_1")).toBeNull();
  });
});
