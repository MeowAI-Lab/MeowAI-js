/**
 * Unit & integration tests covering:
 * - Wave 4 (P1 hardening): AsyncSemaphore, executeLoop try/finally, DeltaChannel inputState/statePatch,
 *   addSubgraph full interrupt metadata, FunctionalWorkflow lock & pending approval guard,
 *   IdempotencyOutbox preemptive claim, SagaOrchestrator persisted+memory merge & Symbol.dispose,
 *   InMemoryNodeCache Command prototype preservation, Rational budget estimate, aforkSession workflow_name,
 *   AlwaysOnCronGuard Symbol.dispose.
 * - Wave 5 (Ontology cross-agent version lock): SharedOntologyRegistry.fromOntologyBundle,
 *   syncFromRemote (/v1/ontology/version & /v1/ontology/schema-hints with independent aud JWT),
 *   assertEnvelopeVersion drift interception.
 * - Wave 6 (CLI chat REPL, MCP flow_component_budget_estimate, ESM subpath lazy-loading SDK & zero eager imports).
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import { runChatRepl } from "../../src/cli.js";
import {
  AlwaysOnCronGuard,
  ApprovalDecisionType,
  Command,
  DEFAULT_MEOWONTOLOGY_AUDIENCE,
  DeltaChannel,
  DeterministicEnv,
  END,
  EffectLedger,
  GenerationFence,
  IdempotencyOutbox,
  InMemoryNodeCache,
  LastValue,
  MeowFlowService,
  NodeRetryPolicy,
  NodeTimeoutPolicy,
  PolicyDeniedError,
  Principal,
  SQLiteCheckpointer,
  START,
  SagaOrchestrator,
  Send,
  SharedOntologyRegistry,
  StateGraph,
  StateSchema,
  Topic,
  WorkflowBlockedError,
  createResumeCommand,
  entrypoint,
  loadMcpServer,
  loadServer,
  task,
} from "../../src/index.js";
import { buildMcpServer } from "../../src/mcp-entry.js";

function makeTempDb(prefix: string): { dir: string; dbPath: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  return { dir, dbPath: path.join(dir, "state.db") };
}

describe("Wave 4 — P1 Hardening", () => {
  it("enforces AsyncSemaphore concurrency limit strictly and rejects NaN maxConcurrency", async () => {
    const schema = new StateSchema([new Topic("done", { accumulate: true })]);
    let inFlight = 0;
    let peak = 0;

    const g = new StateGraph(schema);
    g.addNode("fanout", () =>
      new Command({
        goto: [
          new Send("worker", { id: 1 }),
          new Send("worker", { id: 2 }),
          new Send("worker", { id: 3 }),
          new Send("worker", { id: 4 }),
          new Send("worker", { id: 5 }),
          new Send("worker", { id: 6 }),
        ],
      }),
    );
    g.addNode("worker", async (_s, ctx) => {
      inFlight += 1;
      peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, 15));
      inFlight -= 1;
      return { done: [ctx.send_payload?.["id"] ?? 0] };
    });
    g.addEdge(START, "fanout");
    g.addEdge("worker", END);

    expect(() => g.compile({ maxConcurrency: Number.NaN })).toThrow(/maxConcurrency/);
    expect(() => g.compile({ maxConcurrency: 0 })).toThrow(/maxConcurrency/);
    expect(() => g.compile({ maxConcurrency: 1.5 })).toThrow(/maxConcurrency/);

    const compiled = g.compile({ maxConcurrency: 2 });
    const res = await compiled.ainvoke({}, { threadId: "sem_t1" });
    expect(res.status).toBe("completed");
    expect(peak).toBeLessThanOrEqual(2);
    expect((res.state["done"] as number[]).length).toBe(6);
  });

  it("cleans up activeRuns in executeLoop try/finally when generationFence.acquire fails on aresume", async () => {
    const env = new DeterministicEnv();
    const fence = new GenerationFence({ clock: env.clock, leaseTtlSeconds: 30 });
    const schema = new StateSchema([new LastValue("approved", false)]);
    const g = new StateGraph(schema);
    g.addNode("gate", (_s, ctx) => {
      const cmd = ctx.interrupt({ action: "deploy_step" });
      return { approved: cmd.decision === ApprovalDecisionType.APPROVE };
    });
    g.addEdge(START, "gate");
    g.addEdge("gate", END);

    const compiled = g.compile({ env, generationFence: fence });
    const first = await compiled.ainvoke({}, { threadId: "deadlock_t1" });
    expect(first.status).toBe("interrupted");
    const ticketId = String(first.pending_interrupt!["ticket_id"]);

    // Hold the lease from another owner so executeLoop fails inside generationFence.acquire
    const heldGen = fence.acquire({ threadId: "deadlock_t1", ownerId: "other_worker" });
    const resumeCmd = createResumeCommand({
      ticket_id: ticketId,
      decision: ApprovalDecisionType.APPROVE,
    });
    await expect(
      compiled.aresume(resumeCmd, { threadId: "deadlock_t1", ownerId: "worker_a" }),
    ).rejects.toThrow(WorkflowBlockedError);

    // Release lease — thread must NOT be permanently deadlocked in activeRuns
    fence.release({ threadId: "deadlock_t1", ownerId: "other_worker", generation: heldGen });
    const resumed = await compiled.aresume(resumeCmd, {
      threadId: "deadlock_t1",
      ownerId: "worker_a",
    });
    expect(resumed.status).toBe("completed");
    expect(resumed.state["approved"]).toBe(true);
  });

  it("records DeltaChannel deltas from inputState and atimeTravel statePatch", async () => {
    const env = new DeterministicEnv();
    const rt = new SQLiteCheckpointer(":memory:", { clock: env.clock });
    const schema = new StateSchema([
      new DeltaChannel("items", { snapshotFrequency: 10 }),
      new LastValue("step_tag", ""),
    ]);
    const g = new StateGraph(schema);
    g.addNode("n1", () => ({ items: ["n1_item"], step_tag: "n1" }));
    g.addEdge(START, "n1");
    g.addEdge("n1", END);

    const compiled = g.compile({ runtime: rt, env });
    const r1 = await compiled.ainvoke({ items: ["init_item"] }, { threadId: "delta_t1" });
    expect(r1.state["items"]).toEqual(["init_item", "n1_item"]);

    // Second turn at non-snapshot step (step=2, snapshotFrequency=10) injects inputState into DeltaChannel
    const r2 = await compiled.ainvoke({ items: ["turn2_input"] }, { threadId: "delta_t1" });
    expect(r2.state["items"]).toEqual(["init_item", "n1_item", "turn2_input", "n1_item"]);

    // Reconstruct from checkpoint via ainvoke with no extra input to verify turn2_input was persisted as delta
    const r3 = await compiled.ainvoke({}, { threadId: "delta_t1" });
    expect(r3.state["items"]).toEqual([
      "init_item",
      "n1_item",
      "turn2_input",
      "n1_item",
      "n1_item",
    ]);

    // Time-travel with statePatch on DeltaChannel
    const r4 = await compiled.atimeTravel({
      threadId: "delta_t1",
      checkpointId: r1.checkpoint_id,
      statePatch: { items: ["patched_delta"] },
    });
    expect(r4.state["items"]).toEqual(["init_item", "n1_item", "patched_delta", "n1_item"]);
    rt.close();
  });

  it("addSubgraph propagates assignment_version, plan_hash, and parallel_interrupts tickets", async () => {
    const childSchema = new StateSchema([
      new LastValue("a_ok", false),
      new LastValue("b_ok", false),
    ]);
    const child = new StateGraph(childSchema);
    child.addNode("gate_a", (_s, ctx) => {
      const cmd = ctx.interrupt(
        { gate: "a" },
        { assignmentVersion: 3, planHash: "plan_hash_a_v3" },
      );
      return { a_ok: cmd.decision === ApprovalDecisionType.APPROVE };
    });
    child.addNode("gate_b", (_s, ctx) => {
      const cmd = ctx.interrupt(
        { gate: "b" },
        { assignmentVersion: 4, planHash: "plan_hash_b_v4" },
      );
      return { b_ok: cmd.decision === ApprovalDecisionType.APPROVE };
    });
    child.addEdge(START, "gate_a");
    child.addEdge(START, "gate_b");
    child.addEdge("gate_a", END);
    child.addEdge("gate_b", END);
    const compiledChild = child.compile();

    const parentSchema = new StateSchema([
      new LastValue("a_ok", false),
      new LastValue("b_ok", false),
    ]);
    const parent = new StateGraph(parentSchema);
    parent.addSubgraph("sub_flow", compiledChild);
    parent.addEdge(START, "sub_flow");
    parent.addEdge("sub_flow", END);
    const compiledParent = parent.compile();

    const paused = await compiledParent.ainvoke({}, { threadId: "sub_par_t1" });
    expect(paused.status).toBe("interrupted");
    const pi = paused.pending_interrupt!;
    expect(pi["assignment_version"]).toBe(3);
    expect(pi["plan_hash"]).toBe("plan_hash_a_v3");
    const parList = pi["parallel_interrupts"] as Array<Record<string, unknown>>;
    expect(parList.length).toBe(2);
    expect(parList[0]!["assignment_version"]).toBe(3);
    expect(parList[0]!["plan_hash"]).toBe("plan_hash_a_v3");
    expect(parList[1]!["assignment_version"]).toBe(4);
    expect(parList[1]!["plan_hash"]).toBe("plan_hash_b_v4");

    // Stale assignment_version must be rejected
    await expect(
      compiledParent.aresume(
        createResumeCommand({
          ticket_id: String(parList[0]!["ticket_id"]),
          decision: ApprovalDecisionType.APPROVE,
          assignment_version: 1,
        }),
        { threadId: "sub_par_t1" },
      ),
    ).rejects.toThrow(/STALE_APPROVAL_ASSIGNMENT_VERSION/);

    // Approve first parallel ticket -> still interrupted waiting for second ticket
    const mid = await compiledParent.aresume(
      createResumeCommand({
        ticket_id: String(parList[0]!["ticket_id"]),
        decision: ApprovalDecisionType.APPROVE,
        assignment_version: 3,
      }),
      { threadId: "sub_par_t1" },
    );
    expect(mid.status).toBe("interrupted");
    const remaining = mid.pending_interrupt!["parallel_interrupts"] as Array<
      Record<string, unknown>
    >;
    expect(remaining.length).toBe(1);
    expect(remaining[0]!["ticket_id"]).toBe(parList[1]!["ticket_id"]);

    // Approve second parallel ticket -> completes
    const done = await compiledParent.aresume(
      createResumeCommand({
        ticket_id: String(parList[1]!["ticket_id"]),
        decision: ApprovalDecisionType.APPROVE,
        assignment_version: 4,
      }),
      { threadId: "sub_par_t1" },
    );
    expect(done.status).toBe("completed");
    expect(done.state["a_ok"]).toBe(true);
    expect(done.state["b_ok"]).toBe(true);
  });

  it("FunctionalWorkflow enforces concurrency lock, pending approval guard, and sequential interrupts", async () => {
    let active = 0;
    let maxActive = 0;
    const slowTask = task("slow_op", async (x: number) => {
      active += 1;
      maxActive = Math.max(maxActive, active);
      await new Promise((r) => setTimeout(r, 15));
      active -= 1;
      return x * 2;
    });

    const wf = entrypoint({ name: "guarded_fn" }, async (val: number, ctx) => {
      const doubled = await slowTask(val);
      const firstCmd = ctx.interrupt({ stage: 1, doubled }, { assignmentVersion: 2 });
      const secondCmd = ctx.interrupt({ stage: 2, first: firstCmd.decision }, { assignmentVersion: 3 });
      return { doubled, first: firstCmd.decision, second: secondCmd.decision };
    });

    // Concurrent ainvoke on same thread is serialized (second call hits pending approval guard)
    const [p1, p2] = await Promise.allSettled([
      wf.ainvoke(10, { threadId: "fn_t1" }),
      wf.ainvoke(20, { threadId: "fn_t1" }),
    ]);
    expect(maxActive).toBe(1);
    const fulfilled = [p1, p2].filter((r) => r.status === "fulfilled");
    const rejected = [p1, p2].filter((r) => r.status === "rejected");
    expect(fulfilled.length).toBe(1);
    expect(rejected.length).toBe(1);

    const firstInt = (fulfilled[0] as PromiseFulfilledResult<Awaited<ReturnType<typeof wf.ainvoke>>>).value;
    expect(firstInt.status).toBe("interrupted");
    const ticket1 = String(firstInt.pending_interrupt!["ticket_id"]);

    // Direct ainvoke while interrupted is blocked
    await expect(wf.ainvoke(99, { threadId: "fn_t1" })).rejects.toThrow(WorkflowBlockedError);

    // Resume first interrupt -> hits second interrupt cleanly without cross-talk
    const secondInt = await wf.aresume(
      createResumeCommand({
        ticket_id: ticket1,
        decision: ApprovalDecisionType.APPROVE,
        assignment_version: 2,
      }),
      { threadId: "fn_t1" },
    );
    expect(secondInt.status).toBe("interrupted");
    const ticket2 = String(secondInt.pending_interrupt!["ticket_id"]);
    expect(ticket2).not.toBe(ticket1);

    // Resume second interrupt -> completes
    const finalRes = await wf.aresume(
      createResumeCommand({
        ticket_id: ticket2,
        decision: ApprovalDecisionType.APPROVE,
        assignment_version: 3,
      }),
      { threadId: "fn_t1" },
    );
    expect(finalRes.status).toBe("completed");
    expect(finalRes.value).toEqual({
      doubled: 20,
      first: ApprovalDecisionType.APPROVE,
      second: ApprovalDecisionType.APPROVE,
    });
  });

  it("IdempotencyOutbox preemptive claim blocks TOCTOU & SagaOrchestrator merges persisted + in-memory steps with Symbol.dispose", async () => {
    const { dir, dbPath } = makeTempDb("meowflow_w4_fencing_");
    try {
      const outbox1 = new IdempotencyOutbox({ sqlitePath: dbPath });
      const outbox2 = new IdempotencyOutbox({ sqlitePath: dbPath });
      let releaseFirst!: () => void;
      const blocker = new Promise<void>((r) => {
        releaseFirst = r;
      });
      let sideEffects = 0;

      const p1 = outbox1.executeOnce({
        idempotencyKey: "idem_toctou_1",
        actionDigest: "digest_abc",
        fn: async () => {
          sideEffects += 1;
          await blocker;
          return { ok: true };
        },
      });
      // Allow p1 to claim the in_progress row in SQLite
      await new Promise((r) => setTimeout(r, 10));

      // Second independent outbox instance sees in_progress and fails closed (no double side effect)
      await expect(
        outbox2.executeOnce({
          idempotencyKey: "idem_toctou_1",
          actionDigest: "digest_abc",
          fn: async () => {
            sideEffects += 1;
            return { ok: true };
          },
        }),
      ).rejects.toThrow(/already in progress/i);

      releaseFirst();
      const [res1, cached1] = await p1;
      expect(res1).toEqual({ ok: true });
      expect(cached1).toBe(false);
      expect(sideEffects).toBe(1);

      // Once committed, outbox2 replays cached result without re-running fn
      const [res2, cached2] = await outbox2.executeOnce({
        idempotencyKey: "idem_toctou_1",
        actionDigest: "digest_abc",
        fn: async () => {
          sideEffects += 1;
          return { ok: false };
        },
      });
      expect(res2).toEqual({ ok: true });
      expect(cached2).toBe(true);
      expect(sideEffects).toBe(1);

      outbox1[Symbol.dispose]();
      outbox2[Symbol.dispose]();

      // SagaOrchestrator: register step A, simulate restart, register step B, compensateAll -> both B and A compensated LIFO
      const sagaDb = path.join(dir, "saga.db");
      const order: string[] = [];
      const saga1 = new SagaOrchestrator({ runId: "run_merge", sqlitePath: sagaDb });
      saga1.register("step_a", () => {
        order.push("mem_a");
      });
      saga1[Symbol.dispose]();

      const saga2 = new SagaOrchestrator({ runId: "run_merge", sqlitePath: sagaDb });
      saga2.register("step_b", (k) => {
        order.push(`mem_b:${k}`);
      });
      const compensated = await saga2.compensateAll({
        registry: {
          step_a: (k) => {
            order.push(`reg_a:${k}`);
          },
        },
      });
      expect(compensated).toEqual(["step_b", "step_a"]);
      expect(order).toEqual(["mem_b:run_merge:comp_step_b", "reg_a:run_merge:comp_step_a"]);
      saga2[Symbol.dispose]();

      // EffectLedger & GenerationFence & AlwaysOnCronGuard all support Symbol.dispose
      const ledger = new EffectLedger({ sqlitePath: path.join(dir, "effects.db") });
      ledger[Symbol.dispose]();
      const fence = new GenerationFence({ sqlitePath: path.join(dir, "leases.db") });
      fence[Symbol.dispose]();
      const cron = new AlwaysOnCronGuard({ sqlitePath: path.join(dir, "cron.db") });
      cron[Symbol.dispose]();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("InMemoryNodeCache preserves Command & Send prototypes and rejects NaN policy params", () => {
    expect(() => new NodeRetryPolicy({ maxAttempts: Number.NaN })).toThrow(RangeError);
    expect(() => new NodeTimeoutPolicy({ timeoutSeconds: Number.NaN })).toThrow(RangeError);
    expect(() => new InMemoryNodeCache({ maxEntries: Number.NaN })).toThrow(RangeError);

    const cache = new InMemoryNodeCache({ maxEntries: 16 });
    const cmd = new Command({
      update: { flag: true },
      goto: [new Send("next_node", { x: 42 }, "task_42")],
      graph: Command.PARENT,
    });
    cache.set("k1", cmd, { nowMonotonic: 100, ttlSeconds: 60 });

    const [hit, restored] = cache.get("k1", { nowMonotonic: 110 });
    expect(hit).toBe(true);
    expect(restored).toBeInstanceOf(Command);
    const rCmd = restored as Command;
    expect(rCmd.graph).toBe(Command.PARENT);
    expect(rCmd.update).toEqual({ flag: true });
    expect(Array.isArray(rCmd.goto)).toBe(true);
    const sends = rCmd.goto as readonly Send[];
    expect(sends[0]).toBeInstanceOf(Send);
    expect(sends[0]!.node).toBe("next_node");
    expect(sends[0]!.payload).toEqual({ x: 42 });
  });

  it("MeowFlowService.componentBudgetEstimate uses exact Rational & aforkSession preserves workflow_name", async () => {
    const svc = new MeowFlowService();
    try {
      const est = svc.componentBudgetEstimate({
        model: "frontier-default",
        estimatedInputTokens: 1_000_000,
        maxOutputTokens: 500_000,
        isBatch: false,
      });
      expect(est.worst_case_usd).toMatch(/^\d+\.\d{6}$/);
      expect(est.worst_case_usd_exact).toBeTruthy();
      expect(() =>
        svc.componentBudgetEstimate({
          model: "frontier-default",
          estimatedInputTokens: Number.NaN,
          maxOutputTokens: 100,
        }),
      ).toThrow(RangeError);

      // Register a custom workflow and verify aforkSession preserves its workflow_name
      const customSchema = new StateSchema([
        new LastValue("query", ""),
        new LastValue("answer", ""),
      ]);
      const customGraph = new StateGraph(customSchema);
      customGraph.addNode("echo", (s) => ({ answer: `custom:${String(s["query"])}` }));
      customGraph.addEdge(START, "echo");
      customGraph.addEdge("echo", END);
      svc.registerWorkflow("custom_wf", customGraph.compile());

      const principal = new Principal({
        tenant_id: "t_fork",
        user_id: "u_fork",
        roles: ["operator"],
        scopes: ["read", "write"],
      });
      const run = await svc.astartRun({
        principal,
        query: "hello fork",
        workflowName: "custom_wf",
      });
      const forked = await svc.aforkSession({
        principal,
        sourceSessionId: run.session_id,
      });
      expect(forked.workflow_name).toBe("custom_wf");
    } finally {
      await svc.aclose();
    }
  });
});

describe("Wave 5 — Ontology Cross-Agent Version Lock Federation", () => {
  it("constructs SharedOntologyRegistry from bundle, syncs from remote with independent aud JWT, and blocks version drift", async () => {
    const bundleReg = SharedOntologyRegistry.fromOntologyBundle({
      version: "2026.12.v1",
      terms: { sla_window: "Maximum response latency in hours" },
      allowed_enums: { priority: ["low", "medium", "high"] },
      formulas: { utilization: "active / capacity" },
    });
    expect(bundleReg.version).toBe("2026.12.v1");
    expect(bundleReg.terms.get("sla_window")).toBe("Maximum response latency in hours");
    expect(bundleReg.validatePayload({ priority: "urgent" }).length).toBe(1);

    // Stamp & assert matching envelope
    const stamped = bundleReg.stampEnvelope({ task_id: "t1", payload: { priority: "high" } });
    expect(() => bundleReg.assertEnvelopeVersion(stamped)).not.toThrow();

    // Missing version, drifted version, drifted sha256 must fail closed
    expect(() => bundleReg.assertEnvelopeVersion({ task_id: "t1" })).toThrow(PolicyDeniedError);
    expect(() =>
      bundleReg.assertEnvelopeVersion({ ontology_version: "2026.11.v0" }),
    ).toThrow(/ONTOLOGY_VERSION_DRIFT/);
    expect(() =>
      bundleReg.assertEnvelopeVersion({
        ontology_version: "2026.12.v1",
        ontology_sha256: "0".repeat(64),
      }),
    ).toThrow(/ONTOLOGY_SHA256_DRIFT/);

    // Remote HTTP sync against mocked MeowOntology :8050 endpoints with independent aud JWT
    const capturedRequests: Array<{ url: string; authHeader: string | null }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const hdrs = (init?.headers ?? {}) as Record<string, string>;
      capturedRequests.push({ url, authHeader: hdrs["Authorization"] ?? null });
      if (url.endsWith("/v1/ontology/version")) {
        return new Response(
          JSON.stringify({ version: "2026.12.v2", ontology_sha256: "a".repeat(64) }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/ontology/schema-hints")) {
        return new Response(
          JSON.stringify({
            terms: { entity_code: "Canonical entity identifier" },
            allowed_enums: { state: ["draft", "active", "archived"] },
            formulas: { margin: "(output - input) / output" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const synced = await SharedOntologyRegistry.syncFromRemote({
      baseUrl: "http://127.0.0.1:8050",
      jwtSecret: "test_ontology_jwt_secret_at_least_32_chars_long",
      audience: DEFAULT_MEOWONTOLOGY_AUDIENCE,
      principal: new Principal({
        tenant_id: "t_onto",
        user_id: "agent_planner",
        roles: ["engineer"],
        scopes: ["read"],
      }),
      fetchImpl: mockFetch,
    });

    expect(synced.version).toBe("2026.12.v2");
    expect(synced.remote_sha256).toBe("a".repeat(64));
    expect(synced.terms.get("entity_code")).toBe("Canonical entity identifier");
    expect(capturedRequests.length).toBe(2);

    // Verify independent aud HS256 JWT was sent
    const authHeader = capturedRequests[0]!.authHeader ?? "";
    expect(authHeader.startsWith("Bearer ")).toBe(true);
    const jwtParts = authHeader.slice(7).split(".");
    expect(jwtParts.length).toBe(3);
    const decodedPayload = JSON.parse(
      Buffer.from(jwtParts[1]!, "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    expect(decodedPayload["aud"]).toBe(DEFAULT_MEOWONTOLOGY_AUDIENCE);
    expect(decodedPayload["tenant_id"]).toBe("t_onto");
  });
});

describe("Wave 6 — CLI chat REPL, MCP budget-estimate & ESM Subpath Lazy-Loading SDK", () => {
  it("runs interactive chat REPL multi-turn session with slash commands", async () => {
    const svc = new MeowFlowService();
    try {
      const input = new PassThrough();
      const output = new PassThrough();
      const chunks: string[] = [];
      output.on("data", (d: Buffer) => chunks.push(d.toString("utf8")));

      const replPromise = runChatRepl({
        service: svc,
        principal: new Principal({
          tenant_id: "t_cli",
          user_id: "cli_user",
          roles: ["admin"],
          scopes: ["read", "write", "admin"],
        }),
        input,
        output,
      });

      input.write("/help\n");
      input.write("/workflows\n");
      input.write("hello from repl\n");
      input.write("/session\n");
      input.write("/exit\n");
      input.end();

      const summary = await replPromise;
      expect(summary.turns).toBe(1);
      expect(summary.session_id).toBeTruthy();
      const outText = chunks.join("");
      expect(outText).toContain("Commands:");
      expect(outText).toContain("workflows");
      expect(outText).toContain("Bye.");
    } finally {
      await svc.aclose();
    }
  });

  it("exposes flow_component_budget_estimate MCP tool aligned with REST /v1/components/budget-estimate", async () => {
    const svc = new MeowFlowService();
    const mcp = buildMcpServer(svc);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "test-client", version: "1.0.0" });
    try {
      await mcp.connect(serverTransport);
      await client.connect(clientTransport);
      const tools = await client.listTools();
      expect(tools.tools.some((t) => t.name === "flow_component_budget_estimate")).toBe(true);

      const res = await client.callTool({
        name: "flow_component_budget_estimate",
        arguments: {
          model: "frontier-default",
          estimated_input_tokens: 1000,
          max_output_tokens: 512,
          is_batch: true,
        },
      });
      const textContent = (res.content as Array<{ type: string; text: string }>)[0]!.text;
      const parsed = JSON.parse(textContent) as Record<string, unknown>;
      const expected = svc.componentBudgetEstimate({
        model: "frontier-default",
        estimatedInputTokens: 1000,
        maxOutputTokens: 512,
        isBatch: true,
      });
      expect(parsed).toEqual(expected);
    } finally {
      await client.close();
      await mcp.close();
      await svc.aclose();
    }
  });

  it("lazy-loads server & MCP entries and guarantees zero eager imports of fastify/@modelcontextprotocol/sdk in src/index.ts & src/sdk.ts", async () => {
    // 1. Lazy factory exports work dynamically
    const serverMod = await loadServer();
    expect(typeof serverMod.createApp).toBe("function");
    const mcpMod = await loadMcpServer();
    expect(typeof mcpMod.buildMcpServer).toBe("function");

    // 2. Verify src/sdk.ts and src/index.ts static import graphs have zero fastify / @modelcontextprotocol/sdk / cli.js
    const repoRoot = path.resolve(import.meta.dirname, "../..");
    const indexSrc = fs.readFileSync(path.join(repoRoot, "src/index.ts"), "utf8");
    const sdkSrc = fs.readFileSync(path.join(repoRoot, "src/sdk.ts"), "utf8");
    expect(indexSrc).not.toMatch(/from\s+["'](?:fastify|@modelcontextprotocol\/sdk|\.\/cli\.js|\.\/transports\/(?:app|rest-sse|mcp-server)\.js)["']/);
    expect(sdkSrc).not.toMatch(/from\s+["'](?:fastify|@modelcontextprotocol\/sdk|\.\/cli\.js|\.\/transports\/(?:app|rest-sse|mcp-server)\.js)["']/);

    // 3. Verify package.json exports map contains ".", "./sdk", "./server", "./mcp"
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "package.json"), "utf8")) as {
      exports: Record<string, unknown>;
    };
    expect(Object.keys(pkg.exports)).toEqual(
      expect.arrayContaining([".", "./sdk", "./server", "./mcp"]),
    );

    // 4. If dist/index.js & dist/sdk.js exist, verify in a fresh Node subprocess that neither loads fastify or MCP SDK
    const distIndex = path.join(repoRoot, "dist/index.js");
    const distSdk = path.join(repoRoot, "dist/sdk.js");
    if (fs.existsSync(distIndex) && fs.existsSync(distSdk)) {
      const checkScript = `
        import fs from "node:fs";
        import path from "node:path";
        const root = ${JSON.stringify(path.join(repoRoot, "dist"))};
        const visited = new Set();
        const forbidden = [];
        function walk(file) {
          const abs = path.resolve(file);
          if (visited.has(abs) || !fs.existsSync(abs)) return;
          visited.add(abs);
          const code = fs.readFileSync(abs, "utf8");
          const staticRe = /^\\s*(?:import|export)\\s+(?:[\\s\\S]*?\\s+from\\s+)?["']([^"']+)["']/gm;
          let m;
          while ((m = staticRe.exec(code)) !== null) {
            const spec = m[1];
            if (spec === "fastify" || spec.startsWith("@modelcontextprotocol/sdk") || spec.endsWith("/cli.js") || spec === "./cli.js") {
              forbidden.push({ file: abs, spec });
            } else if (spec.startsWith(".")) {
              walk(path.resolve(path.dirname(abs), spec));
            }
          }
        }
        walk(path.join(root, "index.js"));
        walk(path.join(root, "sdk.js"));
        if (forbidden.length > 0) {
          console.error(JSON.stringify(forbidden));
          process.exit(1);
        }
        await import(path.join(root, "sdk.js"));
        await import(path.join(root, "index.js"));
        console.log("ZERO_EAGER_OK");
      `;
      const stdout = execFileSync(process.execPath, ["--input-type=module", "-e", checkScript], {
        encoding: "utf8",
      });
      expect(stdout.trim()).toBe("ZERO_EAGER_OK");
    }
  });
});
