/**
 * Stage 7 unit tests: VerifierNode (Evaluator-Optimizer + [VIOLATION]|[FIX]|[DOC]),
 * DualModelCrossCheckVerifier + HITL diffs, SubagentRunner ThinControllerGuard + final-write filter,
 * AgentAsToolAdapter, SharedOntologyRegistry, Multi-Expert Send->Synthesizer->Citation flow,
 * DurableStreamQueue Redis attempts/DLQ, StreamEventWorker, Webhook 202 Accepted,
 * PriorityPreemptionScheduler, SyncAsyncLaneRouter & K8s CronJob manifest.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { SchemaFlowPostGuards, ThinControllerGuard } from "@meowai/core";
import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  AgentAsToolAdapter,
  AlwaysOnCronGuard,
  ApprovalDecisionType,
  DeterministicEnv,
  DualModelCrossCheckVerifier,
  DurableStreamQueue,
  HostOwnedMailbox,
  type IsolatedSubagentContext,
  LastValue,
  MeowFlowService,
  ModelContextHandleRegistry,
  PermissionTier,
  PolicyDeniedError,
  Principal,
  PriorityPreemptionScheduler,
  type RedisStreamsClientLike,
  RunContext,
  SharedOntologyRegistry,
  START,
  StateGraph,
  StateSchema,
  StopReason,
  StreamEventWorker,
  StructuredVerifierCapability,
  SubagentRunner,
  SyncAsyncLaneRouter,
  TaskPriority,
  ToolSpec,
  Topic,
  attachDualModelVerificationFlow,
  attachEvaluatorOptimizerFlow,
  attachMultiExpertSynthesisFlow,
  createEvidenceItem,
  createMessage,
  createModelResponse,
  createResumeCommand,
} from "../../src/index.js";
import { createApp } from "../../src/server-entry.js";

function makePrincipal(): Principal {
  return new Principal({
    tenant_id: "t1",
    user_id: "u1",
    roles: ["operator"],
    scopes: ["read", "write"],
  });
}

const SampleOutSchema = z.object({ total: z.number() });

class FakeRedisStreamsClient implements RedisStreamsClientLike {
  public readonly entries = new Map<string, string[]>();
  public readonly pel = new Set<string>();
  public readonly acked: string[] = [];
  public readonly dlqWrites: Array<{ stream: string; args: string[] }> = [];
  private seq = 0;

  public async xadd(stream: string, _id: string, ...args: string[]): Promise<string> {
    if (stream.endsWith(":dlq")) {
      this.dlqWrites.push({ stream, args });
      return `dlq-${this.dlqWrites.length}`;
    }
    this.seq += 1;
    const eid = `${this.seq}-0`;
    this.entries.set(eid, args);
    return eid;
  }

  public async xreadgroup(..._args: unknown[]): Promise<unknown> {
    const out: Array<[string, string[]]> = [];
    for (const [eid, fields] of this.entries.entries()) {
      if (!this.pel.has(eid) && !this.acked.includes(eid)) {
        this.pel.add(eid);
        out.push([eid, fields]);
      }
    }
    return out.length > 0 ? [["meowflow:events", out]] : [];
  }

  public async xautoclaim(..._args: unknown[]): Promise<unknown> {
    const out: Array<[string, string[]]> = [];
    for (const eid of this.pel) {
      const fields = this.entries.get(eid);
      if (fields) out.push([eid, fields]);
    }
    return ["0-0", out];
  }

  public async xack(_stream: string, _group: string, ...ids: string[]): Promise<number> {
    for (const eid of ids) {
      this.pel.delete(eid);
      this.acked.push(eid);
    }
    return ids.length;
  }
}

describe("Stage 7: VerifierNode, Multi-Agent & Event-Driven Runtime", () => {
  it("emits [VIOLATION]|[FIX]|[DOC] & runs Evaluator-Optimizer with draft pruning & HITL escalation", async () => {
    const rawCap = new StructuredVerifierCapability({
      responseFormat: SampleOutSchema,
      docRef: "docs/billing_invariants.md#L10",
      readAfterWriteVerifier: () => ({
        ok: false,
        hint: "State mismatch after write",
        fix: "Re-query ledger balance",
        doc: "docs/raw_check.md#L5",
      }),
    });
    const ctx = new RunContext({
      runId: "r_v1",
      threadId: "t_v1",
      principal: makePrincipal(),
      deps: null,
      env: new DeterministicEnv(),
    });
    const badResp = createModelResponse({
      response_id: "resp_1",
      message: createMessage({ message_id: "m1", role: "assistant", content: '{"wrong": 1}' }),
      stop_reason: StopReason.COMPLETED,
      model: "m",
      provider: "p",
    });
    const dec1 = await rawCap.onStopGate(ctx, [], badResp);
    expect(dec1.action).toBe("continue");
    expect(dec1.nudge_message).toContain("[VIOLATION]");
    expect(dec1.nudge_message).toContain("[FIX]");
    expect(dec1.nudge_message).toContain("[DOC] docs/billing_invariants.md#L10");

    const okResp = createModelResponse({
      response_id: "resp_2",
      message: createMessage({ message_id: "m2", role: "assistant", content: '{"total": 10.0}' }),
      stop_reason: StopReason.COMPLETED,
      model: "m",
      provider: "p",
    });
    const dec2 = await rawCap.onStopGate(ctx, [], okResp);
    expect(dec2.action).toBe("continue");
    expect(dec2.nudge_message).toContain("[DOC] docs/raw_check.md#L5");

    // 2. Graph Evaluator-Optimizer self-heals while pruning old drafts & keeping lessons
    const ontology = new SharedOntologyRegistry({ version: "2.0" });
    ontology.registerEnum("status", ["APPROVED", "PENDING"]);
    const guards = new SchemaFlowPostGuards({
      validIds: new Set(["ORD-1"]),
      idField: "order_id",
      arithmeticCheck: (p) => (Number(p["discount_pct"] ?? 0) <= 30.0 ? null : "discount_pct > 30%"),
    });
    const schema = new StateSchema([
      new LastValue("draft", null),
      new LastValue("verifier_feedback", ""),
      new LastValue("verify_retries", 0),
      new LastValue("verifier_status", ""),
      new LastValue("reflection_lessons", []),
      new LastValue("draft_history", []),
    ]);
    const g = new StateGraph(schema);
    let attempts = 0;
    g.addNode("generate", (state) => {
      attempts += 1;
      if (attempts === 1) {
        return {
          draft: { order_id: "ORD-1", discount_pct: 45.0, status: "APPROVED" },
          draft_history: ["verbose failed draft 1"],
        };
      }
      expect(String(state["verifier_feedback"])).toContain("[VIOLATION]");
      expect(String(state["verifier_feedback"])).toContain("[DOC] SOP-DISCOUNT");
      expect(state["draft_history"]).toEqual([]);
      expect((state["reflection_lessons"] as unknown[]).length).toBe(1);
      return { draft: { order_id: "ORD-1", discount_pct: 20.0, status: "APPROVED" } };
    });
    g.addEdge(START, "generate");
    attachEvaluatorOptimizerFlow(g, {
      generatorNode: "generate",
      postGuards: guards,
      ontology,
      defaultDocRef: "SOP-DISCOUNT",
      maxVerifyRetries: 2,
    });
    const compiled = g.compile();
    const res = await compiled.ainvoke({}, { threadId: "th_eo_1" });
    expect(res.status).toBe("completed");
    expect(res.state["verifier_status"]).toBe("passed");
    expect(attempts).toBe(2);

    // 3. Exhausting maxVerifyRetries interrupts cleanly for HITL takeover
    const g2 = new StateGraph(
      new StateSchema([
        new LastValue("draft", null),
        new LastValue("verifier_feedback", ""),
        new LastValue("verify_retries", 0),
        new LastValue("verifier_status", ""),
      ]),
    );
    g2.addNode("generate", () => ({ draft: { bad: true } }));
    g2.addEdge(START, "generate");
    attachEvaluatorOptimizerFlow(g2, {
      generatorNode: "generate",
      verifierFn: () => [false, "Always fails", "Manual override needed", "DOC-ESC"],
      maxVerifyRetries: 2,
      interruptOnMaxRetries: true,
    });
    const c2 = g2.compile();
    const paused = await c2.ainvoke({}, { threadId: "th_eo_esc" });
    expect(paused.status).toBe("interrupted");
    const pi1 = paused.pending_interrupt as Record<string, unknown>;
    expect((pi1["payload"] as Record<string, unknown>)["reason"]).toBe("VERIFIER_MAX_RETRIES_EXCEEDED");
    const resumed = await c2.aresume(
      createResumeCommand({
        ticket_id: String(pi1["ticket_id"]),
        decision: ApprovalDecisionType.EDIT,
        edited_arguments: { fixed_by_human: true },
      }),
      { threadId: "th_eo_esc" },
    );
    expect(resumed.status).toBe("completed");
    expect(resumed.state["verifier_status"]).toBe("passed");
    expect(resumed.state["draft"]).toEqual({ fixed_by_human: true });
  });

  it("enforces heterogeneous DualModelCrossCheckVerifier + arithmetic check + HITL conflict resolution", async () => {
    const pSame = { model_id: "m1", provider: "openai", payload: { revenue: 100.0 } };
    const sSame = { model_id: "m2", provider: "OpenAI", payload: { revenue: 100.0 } };
    expect(() => DualModelCrossCheckVerifier.compare(pSame, sSame)).toThrow(PolicyDeniedError);

    const arithCheck = (p: Record<string, unknown>): string | null =>
      Math.abs(Number(p["revenue"]) - Number(p["cost"]) - Number(p["profit"])) <= 1e-6
        ? null
        : "revenue - cost != profit";

    const vOk = DualModelCrossCheckVerifier.compare(
      { model_id: "gpt-4o", provider: "openai", payload: { revenue: 100.0, cost: 60.0, profit: 40.0 } },
      { model_id: "claude-3-7", provider: "anthropic", payload: { revenue: 100.0, cost: 60.0, profit: 40.0 } },
      { arithmeticCheck: arithCheck },
    );
    expect(vOk.matched).toBe(true);
    expect(vOk.verified_payload?.["profit"]).toBe(40.0);

    const schema = new StateSchema([
      new LastValue("doc_id", ""),
      new LastValue("verified_extraction", null),
      new LastValue("conflict_diffs", []),
      new LastValue("crosscheck_status", ""),
    ]);
    const g = new StateGraph(schema);
    g.addNode("load", (s) => ({ doc_id: s["doc_id"] }));
    g.addEdge(START, "load");
    attachDualModelVerificationFlow(g, {
      sourceNode: "load",
      primaryExtractor: () => ({
        model_id: "gpt-4o",
        provider: "openai",
        payload: { revenue: 100.0, cost: 60.0, profit: 40.0 },
      }),
      secondaryExtractor: () => ({
        model_id: "gemini-2.5",
        provider: "google",
        payload: { revenue: 100.0, cost: 65.0, profit: 35.0 },
      }),
      arithmeticCheck: arithCheck,
    });
    const compiled = g.compile();
    const paused = await compiled.ainvoke({ doc_id: "Q4" }, { threadId: "th_dual_1" });
    expect(paused.status).toBe("interrupted");
    const pi2 = paused.pending_interrupt as Record<string, unknown>;
    const diffs = (pi2["payload"] as Record<string, unknown>)["conflict_diffs"] as Array<{
      field: string;
    }>;
    expect(diffs.map((d) => d.field).sort()).toEqual(["cost", "profit"]);

    const resumed = await compiled.aresume(
      createResumeCommand({
        ticket_id: String(pi2["ticket_id"]),
        decision: ApprovalDecisionType.EDIT,
        edited_arguments: { revenue: 100.0, cost: 60.0, profit: 40.0 },
      }),
      { threadId: "th_dual_1" },
    );
    expect(resumed.status).toBe("completed");
    expect(resumed.state["crosscheck_status"]).toBe("resolved_by_hitl");
    expect(resumed.state["verified_extraction"]).toEqual({ revenue: 100.0, cost: 60.0, profit: 40.0 });
  });

  it("enforces ThinControllerGuard, strips final-write/egress tools, wraps AgentAsTool, validates Ontology & Multi-Expert synthesis", async () => {
    const seenTools: string[] = [];
    const runner = new SubagentRunner({
      executorFn: async (ctx: IsolatedSubagentContext) => {
        seenTools.push(...ctx.tools.map((t) => t.name));
        return "DIRTY_LOG_CHUNK ".repeat(2000);
      },
      thinControllerGuard: new ThinControllerGuard({ maxControllerTokens: 512 }),
      forbidFinalWriteTools: true,
    });
    const tools = [
      new ToolSpec({ name: "search_kb", description: "Read KB", permission_tier: PermissionTier.L0_READ }),
      new ToolSpec({ name: "publish_final_answer", description: "Write final", permission_tier: PermissionTier.L0_READ }),
      new ToolSpec({
        name: "send_email",
        description: "External egress",
        permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
        is_egress: true,
      }),
      new ToolSpec({
        name: "commit_order",
        description: "High risk write",
        permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
      }),
    ];

    await expect(
      runner.runAttributed({
        executorId: "ex_over",
        parentPrincipal: makePrincipal(),
        availableTools: tools,
        brief: "check",
        controllerContextTexts: ["x".repeat(5000)],
      }),
    ).rejects.toThrow(PolicyDeniedError);

    const agentTool = new AgentAsToolAdapter({
      runner,
      name: "research_specialist",
      description: "Isolated research expert",
      availableTools: tools,
    });
    const env = await agentTool.execute({
      arguments: { brief: "Inspect logs" },
      principal: makePrincipal(),
    });
    expect(env.ok).toBe(true);
    const data = env.data as Record<string, unknown>;
    expect(data["compressed"]).toBe(true);
    expect(Buffer.byteLength(String(data["summary"]), "utf8")).toBeLessThanOrEqual(900);
    expect(data["executor_id"]).toBe("research_specialist_1");
    expect(seenTools).toEqual(["search_kb"]);

    const ont = new SharedOntologyRegistry({ version: "1.2" });
    ont.registerTerm("GMV", "Gross Merchandise Value");
    ont.registerEnum("risk_tier", ["LOW", "HIGH"]);
    ont.registerFormula("margin", "(revenue - cost) / revenue");
    expect(ont.renderPromptBlock()).toContain("GMV");
    expect(ont.validatePayload({ risk_tier: "HIGH" })).toEqual([]);
    expect(ont.validatePayload({ risk_tier: "UNKNOWN" })).toHaveLength(1);

    const mb = new HostOwnedMailbox({ maxInboxes: 2, maxMessagesPerInbox: 2 });
    mb.post({ recipient: "a", sender: "s", content: "1" });
    mb.post({ recipient: "a", sender: "s", content: "2" });
    mb.post({ recipient: "a", sender: "s", content: "3" });
    expect(mb.drainForHost("a").map((m) => m["content"])).toEqual(["2", "3"]);

    // Multi-expert Send fan-out -> tool-free synthesizer -> VerbatimCitationGate byte check
    const reg = new ModelContextHandleRegistry();
    const validHandle = reg.register(
      createEvidenceItem({
        evidence_id: "ev_1",
        tenant_id: "t1",
        source_uri: "doc://sec1",
        locator: "sec1",
        verbatim_text: "Quarterly margin reached 40.0 percent.",
        score: 0.95,
      }),
    );
    const sg = new StateGraph(
      new StateSchema([
        new LastValue("expert_tasks", []),
        new Topic("expert_reports", { accumulate: true }),
        new LastValue("final_answer", ""),
        new LastValue("citation_violations", []),
      ]),
    );
    sg.addNode("plan", (s) => ({ expert_tasks: s["expert_tasks"] }));
    sg.addEdge(START, "plan");
    attachMultiExpertSynthesisFlow(sg, {
      plannerNode: "plan",
      expertFn: (st) => `Finding by ${String(st["executor_id"])}: ${String(st["brief"])}`,
      synthesizerFn: (reports) =>
        `Combined(${reports.length}): valid [${validHandle}] and fake [chunk://999]`,
      citationRegistry: reg,
      maxExperts: 3,
    });
    const compiledSg = sg.compile();
    const out = await compiledSg.ainvoke(
      {
        expert_tasks: [
          { executor_id: "exp_a", brief: "A" },
          { executor_id: "exp_b", brief: "B" },
        ],
      },
      { threadId: "th_multi_1" },
    );
    expect(out.status).toBe("completed");
    expect((out.state["expert_reports"] as unknown[]).length).toBe(2);
    expect(String(out.state["final_answer"])).toContain(validHandle);
    expect(String(out.state["final_answer"])).toContain("[UNVERIFIED_CITATION_STRIPPED]");
    expect((out.state["citation_violations"] as unknown[]).length).toBe(1);

    await expect(
      compiledSg.ainvoke(
        { expert_tasks: [{ brief: "1" }, { brief: "2" }, { brief: "3" }, { brief: "4" }] },
        { threadId: "th_multi_over" },
      ),
    ).rejects.toThrow(PolicyDeniedError);
  });

  it("handles Redis Streams attempts/DLQ, StreamEventWorker, Webhook 202, KPI preemption & Sync/Batch lane split", async () => {
    // 1. Redis Streams attempts increment across XREADGROUP -> XAUTOCLAIM -> DLQ + XACK
    const fakeRedis = new FakeRedisStreamsClient();
    const q = new DurableStreamQueue({
      redisClient: fakeRedis,
      maxDeliveryAttempts: 2,
    });
    await q.publishAsync({ eventId: "ev_poison", payload: { kind: "bad" } });

    const seen: Array<readonly [string, number]> = [];
    const worker = new StreamEventWorker({
      queue: q,
      handler: (msg) => {
        seen.push([msg.event_id, msg.attempts]);
        throw new Error("boom");
      },
      reclaimIdleMs: 100,
    });

    const rep1 = await worker.processOnce({ batchSize: 5, reclaimStale: false });
    expect(rep1.retried).toBe(1);
    expect(rep1.dead_lettered).toBe(0);
    expect(fakeRedis.dlqWrites).toHaveLength(0);
    expect(fakeRedis.pel.size).toBe(1);

    const rep2 = await worker.processOnce({ batchSize: 5, reclaimStale: true });
    expect(rep2.claimed_stale).toBe(1);
    expect(rep2.dead_lettered).toBe(1);
    expect(seen).toEqual([
      ["ev_poison", 1],
      ["ev_poison", 2],
    ]);
    expect(fakeRedis.dlqWrites).toHaveLength(1);
    expect(fakeRedis.pel.size).toBe(0);
    expect(fakeRedis.acked).toHaveLength(1);

    // 2. Webhook returns HTTP 202 Accepted
    const svc = new MeowFlowService();
    const app = createApp(svc);
    const rawBody = JSON.stringify({ event: "ticket_opened", id: 42 });
    const ts = Math.floor(Date.now() / 1000);
    const sig = svc.webhook_verifier.sign(rawBody, { timestamp: ts, turnId: "wt1", callId: "wc1" });
    const resp202 = await app.inject({
      method: "POST",
      url: "/v1/triggers/webhook",
      headers: {
        host: "localhost",
        "content-type": "application/json",
        "x-meowflow-signature": sig,
        "x-meowflow-timestamp": String(ts),
        "x-meowflow-turn-id": "wt1",
        "x-meowflow-call-id": "wc1",
      },
      payload: rawBody,
    });
    expect(resp202.statusCode).toBe(202);
    expect(resp202.json().accepted).toBe(true);
    await app.close();

    // 3. AlwaysOnCronGuard toggles credentials cleanly via public setter
    const cron = new AlwaysOnCronGuard({ serverCredentialsConfigured: false });
    expect(() =>
      cron.evaluateJob({ jobId: "j1", tier: PermissionTier.L0_READ, dryRun: false }),
    ).toThrow(PolicyDeniedError);
    cron.server_credentials_configured = true;
    const resCron = cron.evaluateJob({ jobId: "j1", tier: PermissionTier.L0_READ, dryRun: false });
    expect(resCron["executed_real_send"]).toBe(true);
    cron.close();

    // 4. PriorityPreemptionScheduler preempts P2 patrols on KPI breach
    const sched = new PriorityPreemptionScheduler({
      kpiRules: [{ metric_name: "p99_error_rate", threshold: 0.05, comparator: "gt" }],
    });
    sched.enqueue({ task_id: "p2_patrol", priority: TaskPriority.P2_PATROL, kind: "patrol" });
    sched.enqueue({ task_id: "p0_stop_loss", priority: TaskPriority.P0_CRITICAL, kind: "mitigation" });
    const alerts = sched.evaluateKpis({ p99_error_rate: 0.12 });
    expect(alerts).toHaveLength(1);
    expect(sched.p2_suspended).toBe(true);
    expect(sched.dequeueNext()?.task_id).toBe("p0_stop_loss");
    expect(sched.dequeueNext()).toBeNull();
    sched.evaluateKpis({ p99_error_rate: 0.01 });
    expect(sched.p2_suspended).toBe(false);
    expect(sched.dequeueNext()?.task_id).toBe("p2_patrol");

    // 5. SyncAsyncLaneRouter peels offline QA/audit onto 50%-cheaper Batch API lane
    const laneRouter = new SyncAsyncLaneRouter();
    expect(laneRouter.classify({ taskType: "chat_support", interactive: true }).lane).toBe(
      "sync_realtime",
    );
    const batchDec = laneRouter.enqueueIfBatch({
      jobId: "qa_1",
      taskType: "qa_scoring",
      payload: { run_id: "r1" },
    });
    expect(batchDec.lane).toBe("async_batch");
    expect(batchDec.is_batch).toBe(true);
    expect(batchDec.estimated_discount_pct).toBe(50);
    const drained = laneRouter.drainBatchJobs();
    expect(drained).toHaveLength(1);
    expect(drained[0]?.["is_batch"]).toBe(true);
  });

  it("includes hardened enterprise K8s CronJob manifest", () => {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const k8sText = fs.readFileSync(path.resolve(here, "../../deploy/k8s.yaml"), "utf8");
    expect(k8sText).toContain("kind: CronJob");
    expect(k8sText).toContain("concurrencyPolicy: Forbid");
    expect(k8sText).toContain("readOnlyRootFilesystem: true");
    expect(k8sText).toContain("dry_run: true");
  });
});
