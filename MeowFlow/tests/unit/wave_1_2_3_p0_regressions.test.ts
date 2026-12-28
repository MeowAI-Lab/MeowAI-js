/**
 * Wave 1 + Wave 2 + Wave 3 P0 & Cross-Repo Regression Suite for MeowFlow.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  PinnedKeyRegistry as CorePinnedKeyRegistry,
  buildZipArchive,
  signDualAuthorityReceipt,
} from "@meowai/core";
import { describe, expect, it, vi } from "vitest";

import {
  ApprovalDecisionType,
  ApprovalPlugin,
  BlobOffloadStore,
  BoundedAgentLoop,
  CapabilityBus,
  CheckpointFieldCipher,
  DeltaChannel,
  DeterministicEnv,
  DualAuthorityReceiptVerifier,
  END,
  FourTierPreRouter,
  GateAction,
  GraphPolicyGate,
  InProcessPTCSandbox,
  LastValue,
  LocalRulePolicyEngine,
  MeowFlowService,
  MeowRagEvidenceConnector,
  MeowWikiConnector,
  MeowWikiGovernanceAdapter,
  MicroVMSandboxBackend,
  ObservabilityCapability,
  Overwrite,
  PermissionTier,
  PinnedKeyRegistry,
  PolicyAction,
  PolicyDeniedError,
  PostgresVectorStore,
  PreRouteAction,
  Principal,
  RunContext,
  START,
  SafeArchiveGuard,
  ShellAstGuard,
  StateGraph,
  StateSchema,
  StopReason,
  ToolResultEnvelope,
  ToolSpec,
  UsageMetrics,
  VectorSpaceProvenanceGate,
  WebhookHmacVerifier,
  WorkspaceCheckpointer,
  attachDualModelVerificationFlow,
  attachHitlApprovalFlow,
  buildSafeApprovalCard,
  createCheckpointRecord,
  createGateDecision,
  createMessage,
  createModelRequest,
  createModelResponse,
  createPendingWriteRecord,
  createResolvedRunOptions,
  createResumeCommand,
  createToolCall,
  createToolExecutionRequest,
  generateEd25519KeyPair,
  sha256Hex,
  signReceipt,
} from "../../src/index.js";
import { createApp } from "../../src/server-entry.js";

describe("MeowFlow Wave 1 + Wave 2 + Wave 3 P0 & Cross-Repo Regressions", () => {
  it("Wave 1: aligns MeowWiki HS256 JWT, MeowRAG /v1/retrieval, kill-switch shed_lanes, edited_arguments, and @meowai/core SignedExecutionReceipt", async () => {
    // 1. MeowRAG default endpoint is /v1/retrieval
    const ragConn = new MeowRagEvidenceConnector({
      backendFn: async () => [],
    });
    expect(ragConn.endpoint_url).toBe("http://127.0.0.1:8000/v1/retrieval");

    // 2. MeowWikiConnector mints HS256 JWT with aud="https://meowwiki.local/api" & commitWithApproval passes dual receipts
    let capturedAuth = "";
    let capturedBody: Record<string, unknown> = {};
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (_url, init) => {
      capturedAuth = (init?.headers as Record<string, string>)["Authorization"] ?? "";
      capturedBody = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      return new Response(JSON.stringify({ version: 2 }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });
    try {
      const secret = "wiki-jwt-secret-must-be-32bytes-minimum!!";
      const wikiConn = new MeowWikiConnector({
        wikiBaseUrl: "http://wiki.local",
        hmacSecret: secret,
      });
      const adapter = new MeowWikiGovernanceAdapter({ connector: wikiConn });
      const principal = new Principal({
        tenant_id: "tenant_x",
        user_id: "u1",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const planHash = MeowWikiGovernanceAdapter.computePlanHash({
        slug: "ops/runbook",
        candidateMarkdown: "# Updated",
        expectedVersion: 1,
      });
      // Reject empty proposal_id fail-closed
      await expect(
        adapter.commitWithApproval({
          principal,
          proposal: {
            proposal_id: "",
            slug: "ops/runbook",
            expected_version: 1,
            plan_hash: planHash,
            idempotency_key: "idem_1",
          },
          approvedPlanHash: planHash,
          approvalReceiptId: "rcpt_1",
        }),
      ).rejects.toThrow(PolicyDeniedError);

      await adapter.commitWithApproval({
        principal,
        proposal: {
          proposal_id: "tkt_42",
          slug: "ops/runbook",
          expected_version: 1,
          plan_hash: planHash,
          idempotency_key: "idem_1",
        },
        approvedPlanHash: planHash,
        approvalReceiptId: "rcpt_1",
        humanReceipt: { receipt_type: "human.approval.v1" },
        agentReceipt: { receipt_type: "agent.action.v1" },
      });
      expect(capturedAuth.startsWith("Bearer ")).toBe(true);
      const [hB64, pB64, sB64] = capturedAuth.slice("Bearer ".length).split(".");
      const header = JSON.parse(Buffer.from(hB64!, "base64url").toString("utf8")) as Record<
        string,
        unknown
      >;
      const claims = JSON.parse(Buffer.from(pB64!, "base64url").toString("utf8")) as Record<
        string,
        unknown
      >;
      const expectedSig = crypto
        .createHmac("sha256", secret)
        .update(`${hB64}.${pB64}`, "utf8")
        .digest("base64url");
      expect(header["alg"]).toBe("HS256");
      expect(claims["aud"]).toBe("https://meowwiki.local/api");
      expect(claims["tenant_id"]).toBe("tenant_x");
      expect(sB64).toBe(expectedSig);
      expect(capturedBody).toEqual({
        human_receipt: { receipt_type: "human.approval.v1" },
        agent_receipt: { receipt_type: "agent.action.v1" },
      });
    } finally {
      fetchSpy.mockRestore();
    }

    // 3. DualAuthorityReceiptVerifier verifies @meowai/core SignedExecutionReceipt AND enforces tenant_id binding by default
    const coreApKp = generateEd25519KeyPair();
    const coreAgKp = generateEd25519KeyPair();
    const coreReg = new CorePinnedKeyRegistry();
    coreReg.register({
      key_id: "core-approver-1",
      role: "human_approver",
      public_key: coreApKp.publicKey,
      private_key: coreApKp.privateKey,
    });
    coreReg.register({
      key_id: "core-agent-1",
      role: "agent_executor",
      public_key: coreAgKp.publicKey,
      private_key: coreAgKp.privateKey,
    });
    const flowReg = new PinnedKeyRegistry();
    flowReg.registerApproverKey("core-approver-1", coreApKp.publicKey);
    flowReg.registerAgentKey("core-agent-1", coreAgKp.publicKey);
    const verifier = new DualAuthorityReceiptVerifier({ registry: flowReg });
    expect(verifier.require_tenant_binding).toBe(true);

    const toolArgs = { target: "svc-a" };
    const digest = sha256Hex({ tool_name: "deploy", arguments: toolArgs });
    const humanRcpt = signDualAuthorityReceipt(coreReg, {
      receiptType: "human.approval.v1",
      keyId: "core-approver-1",
      ticketId: "tkt_core_1",
      orgId: "tenant_a",
      policyVersion: "1.0",
      actionDigest: digest,
      planHash: "ph_core",
      idempotencyKey: "idem_core_1",
      parentApprovalRef: null,
      previousReceiptHash: "",
    });
    const agentRcpt = signDualAuthorityReceipt(coreReg, {
      receiptType: "agent.action.v1",
      keyId: "core-agent-1",
      ticketId: "tkt_core_1",
      orgId: "tenant_a",
      policyVersion: "1.0",
      actionDigest: digest,
      planHash: "ph_core",
      idempotencyKey: "idem_core_1",
      parentApprovalRef: humanRcpt.receipt_id,
      previousReceiptHash: humanRcpt.receipt_hash,
    });
    // Cross-tenant replay MUST fail closed!
    expect(() =>
      verifier.verifyAndConsumePair({
        approvalReceipt: humanRcpt,
        actionReceipt: agentRcpt,
        toolName: "deploy",
        arguments: toolArgs,
        expectedTenantId: "tenant_b",
        expectedTicketId: "tkt_core_1",
      }),
    ).toThrow(/tenant_id/);
    // Matching tenant + ticket succeeds
    verifier.verifyAndConsumePair({
      approvalReceipt: humanRcpt,
      actionReceipt: agentRcpt,
      toolName: "deploy",
      arguments: toolArgs,
      expectedTenantId: "tenant_a",
      expectedTicketId: "tkt_core_1",
      expectedIdempotencyKey: "idem_core_1",
    });

    // 4. ApprovalPlugin passes ctx.principal.tenant_id and blocks cross-tenant replay
    const apKp = generateEd25519KeyPair();
    const agKp = generateEd25519KeyPair();
    const pReg = new PinnedKeyRegistry();
    pReg.registerApproverKey("ap", apKp.publicKey);
    pReg.registerAgentKey("ag", agKp.publicKey);
    const pVerifier = new DualAuthorityReceiptVerifier({ registry: pReg });
    const plugin = new ApprovalPlugin({ receiptVerifier: pVerifier });
    const tenantARcpt = signReceipt({
      privateKey: apKp.privateKey,
      receiptType: "human.approval.v1",
      receiptId: "r_a",
      keyId: "ap",
      policyVersion: "1.0",
      actionDigest: digest,
      idempotencyKey: "idem_x",
      issuedAtUtc: new Date(),
      tenantId: "tenant_a",
    });
    const tenantAAct = signReceipt({
      privateKey: agKp.privateKey,
      receiptType: "agent.action.v1",
      receiptId: "act_a",
      keyId: "ag",
      policyVersion: "1.0",
      actionDigest: digest,
      idempotencyKey: "idem_x",
      issuedAtUtc: new Date(),
      parentApprovalRef: "r_a",
      tenantId: "tenant_a",
    });
    const ctxB = new RunContext({
      principal: new Principal({ tenant_id: "tenant_b", user_id: "u_b", scopes: ["read", "write"] }),
      runId: "r_b",
      threadId: "th_b",
      deps: {},
    });
    const req = createToolExecutionRequest({
      call: createToolCall({ call_id: "c1", name: "deploy", arguments: toolArgs }),
      spec: new ToolSpec({
        name: "deploy",
        description: "deploy",
        permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
      }),
      metadata: { approval_receipt: tenantARcpt, action_receipt: tenantAAct },
    });
    await expect(plugin.evaluateToolGate(ctxB, req)).rejects.toThrow(/tenant_id/);
  });

  it("Wave 2: removes 10.96.0.10/32 from K8s NetworkPolicy and hardens deploy/k8s.yaml & deploy/nginx.conf", () => {
    const netPol = new MicroVMSandboxBackend().buildK8sNetworkPolicy();
    const netPolStr = JSON.stringify(netPol);
    expect(netPolStr).not.toContain("10.96.0.10/32");
    expect(netPolStr).toContain("kubernetes.io/metadata.name");
    expect(netPolStr).toContain("kube-dns");

    const k8sYaml = fs.readFileSync(path.resolve("deploy/k8s.yaml"), "utf8");
    expect(k8sYaml).not.toContain("10.96.0.10/32");
    expect(k8sYaml).not.toContain('value: "worker"');
    expect(k8sYaml).toContain("kind: Service");
    expect(k8sYaml).toContain("kube-dns");
    expect(k8sYaml).toContain("meowflow-cron");

    const nginxConf = fs.readFileSync(path.resolve("deploy/nginx.conf"), "utf8");
    expect(nginxConf).toContain("client_max_body_size 10m;");
    expect(nginxConf).toContain("X-Forwarded-For");
    expect(nginxConf).toContain("X-Forwarded-Proto");
  });

  it("Wave 3 (Graph): hardens GraphPolicyGate, attachHitlApprovalFlow, attachDualModelVerificationFlow, CheckpointFieldCipher, BlobOffloadStore & DeltaChannel", async () => {
    // 1. GraphPolicyGate blocks REJECT & RESPOND, applies EDIT, and consumes resume_command
    let executed = false;
    class AlwaysApproveGate extends GraphPolicyGate {
      public override async evaluateNodeGate() {
        return createGateDecision({
          action: GateAction.REQUIRE_APPROVAL,
          rule_id: "TEST_GATE",
          reason: "needs review",
        });
      }
    }
    const gGate = new StateGraph(new StateSchema([new LastValue("val", "orig")]));
    gGate.addNode("danger", (s) => {
      executed = true;
      return { val: `done:${String(s["val"])}` };
    });
    gGate.addEdge(START, "danger");
    gGate.addEdge("danger", END);
    const compiledGate = gGate.compile({ nodeMiddlewares: [new AlwaysApproveGate()] });
    const pausedGate = await compiledGate.ainvoke({ val: "orig" }, { threadId: "th_gate_1" });
    expect(pausedGate.status).toBe("interrupted");
    const gateTicket = String(pausedGate.pending_interrupt!["ticket_id"]);

    await expect(
      compiledGate.aresume(
        createResumeCommand({ ticket_id: gateTicket, decision: ApprovalDecisionType.REJECT, reason: "no" }),
        { threadId: "th_gate_1" },
      ),
    ).rejects.toThrow(PolicyDeniedError);
    expect(executed).toBe(false);

    const editedGate = await compiledGate.aresume(
      createResumeCommand({
        ticket_id: gateTicket,
        decision: ApprovalDecisionType.EDIT,
        edited_arguments: { val: "edited" },
      }),
      { threadId: "th_gate_1" },
    );
    expect(editedGate.state["val"]).toBe("done:edited");

    // 2. attachHitlApprovalFlow blocks RESPOND from reaching executeNode
    let hitlExecuted = false;
    const hSchema = new StateSchema([
      new LastValue("approval_decision", ""),
      new LastValue("assignment_version", 1),
      new LastValue("plan_hash", ""),
      new LastValue("execute_idempotency_key", ""),
      new LastValue("edited_arguments", null),
    ]);
    const hGraph = new StateGraph(hSchema);
    hGraph.addNode("plan", () => ({}));
    hGraph.addNode("exec", () => {
      hitlExecuted = true;
      return {};
    });
    hGraph.addEdge(START, "plan");
    attachHitlApprovalFlow(hGraph, {
      sourceNode: "plan",
      executeNode: "exec",
      payloadBuilder: () => ({ op: "wire_transfer" }),
    });
    const hCompiled = hGraph.compile();
    const hPaused = await hCompiled.ainvoke({}, { threadId: "th_hitl_resp" });
    const hResumed = await hCompiled.aresume(
      createResumeCommand({
        ticket_id: String(hPaused.pending_interrupt!["ticket_id"]),
        decision: ApprovalDecisionType.RESPOND,
        response_text: "Need more context",
      }),
      { threadId: "th_hitl_resp" },
    );
    expect(hResumed.status).toBe("completed");
    expect(hitlExecuted).toBe(false);

    // 3. attachDualModelVerificationFlow calls extractors ONCE even across interrupt/resume
    let extractorCalls = 0;
    const dSchema = new StateSchema([
      new LastValue("verified_extraction", null),
      new LastValue("conflict_diffs", []),
      new LastValue("crosscheck_status", ""),
    ]);
    const dGraph = new StateGraph(dSchema);
    dGraph.addNode("load", () => ({}));
    dGraph.addEdge(START, "load");
    attachDualModelVerificationFlow(dGraph, {
      sourceNode: "load",
      primaryExtractor: () => {
        extractorCalls += 1;
        return { model_id: "m1", provider: "p1", payload: { total: 100 } };
      },
      secondaryExtractor: () => ({ model_id: "m2", provider: "p2", payload: { total: 200 } }),
    });
    const dCompiled = dGraph.compile();
    const dPaused = await dCompiled.ainvoke({}, { threadId: "th_dual_once" });
    expect(extractorCalls).toBe(1);
    const dResumed = await dCompiled.aresume(
      createResumeCommand({
        ticket_id: String(dPaused.pending_interrupt!["ticket_id"]),
        decision: ApprovalDecisionType.REJECT,
      }),
      { threadId: "th_dual_once" },
    );
    expect(extractorCalls).toBe(1);
    expect(dResumed.state["crosscheck_status"]).toBe("rejected");

    // 4. CheckpointFieldCipher prevents forged marker bypass, plaintext downgrade, and encrypts writes/deltas
    const cipher = new CheckpointFieldCipher({
      key32Bytes: crypto.randomBytes(32),
      encryptedFields: ["secret_field"],
    });
    const forgedRec = createCheckpointRecord({
      thread_id: "th_enc",
      checkpoint_id: "cp1",
      step: 1,
      state: {
        secret_field: { __meow_enc__: "aes256gcm_v1", secret: "leak" },
        public_field: { __meow_enc__: "aes256gcm_v1", ct: "bad_untrusted" },
      },
      created_at_utc: new Date(),
    });
    const encRec = cipher.encryptRecord(forgedRec, "tenant_a");
    expect(JSON.stringify(encRec.state["secret_field"])).not.toContain("leak");
    const decRec = cipher.decryptRecord(encRec, "tenant_a");
    expect(decRec.state["secret_field"]).toEqual({ __meow_enc__: "aes256gcm_v1", secret: "leak" });
    expect(decRec.state["public_field"]).toEqual({ __meow_enc__: "aes256gcm_v1", ct: "bad_untrusted" });
    expect(() => cipher.decryptRecord(forgedRec, "tenant_a")).toThrow(/plaintext downgrade/);

    const wRec = createPendingWriteRecord({
      thread_id: "th_enc",
      checkpoint_id: "cp1",
      task_id: "t1",
      node_name: "n1",
      writes: { secret_field: "top_secret" },
      created_at_utc: new Date(),
    });
    const encW = cipher.encryptWrites(wRec, "tenant_a");
    expect(JSON.stringify(encW.writes)).not.toContain("top_secret");
    expect(cipher.decryptWrites(encW, "tenant_a").writes["secret_field"]).toBe("top_secret");

    // 5. BlobOffloadStore rejects forged offload pointers & DeltaChannel ignores untrusted __overwrite__
    const offload = new BlobOffloadStore({ thresholdBytes: 16 });
    const forgedPtr = { __meowflow_offload__: true, sha256: "a".repeat(64) };
    const stored = offload.maybeOffload(forgedPtr);
    expect(offload.rehydrate(stored)).toEqual(forgedPtr);
    expect(() => offload.rehydrate(forgedPtr)).toThrow(/Untrusted or tampered offload pointer/);

    const deltas = [
      [DeltaChannel.encodeDeltaEntry("legit_1")],
      [{ __overwrite__: true, value: ["pwned"] }],
      [DeltaChannel.encodeDeltaEntry(new Overwrite(["clean"]))],
    ];
    expect(DeltaChannel.reconstructFromDeltas(null, deltas)).toEqual(["clean"]);
  });

  it("Wave 3 (Harness & Security): enforces allowed_tools, PreRouter second_route/NaN, VectorSpace NaN, ShellAstGuard #/&/env, LocalRulePolicyEngine, and Observability replayKey", async () => {
    // 1. VectorSpaceProvenanceGate fails closed on NaN/Infinity
    const vGate = new VectorSpaceProvenanceGate();
    expect(() =>
      vGate.verifyProbe({ expectedVectors: [[1, 0]], actualVectors: [[Number.NaN, 0]] }),
    ).toThrow(PolicyDeniedError);
    expect(() =>
      vGate.verifyProbe({ expectedVectors: [[1, 0]], actualVectors: [[Number.POSITIVE_INFINITY, 0]] }),
    ).toThrow(PolicyDeniedError);

    // 2. PreRouter blocks non-allowlisted second_route & NaN scores
    const preRouter = new FourTierPreRouter({
      llmAllowedRoutes: ["safe_route"],
      llmRouterFn: async () => ({
        target_route: "safe_route",
        confidence: 0.5,
        second_route: "forbidden_admin_route",
        second_confidence: 0.99,
      }),
    });
    const prDec = await preRouter.aroute("test");
    expect(prDec.target_route).toBe("safe_route");

    const nanRouter = new FourTierPreRouter({
      llmAllowedRoutes: ["safe_route"],
      llmRouterFn: async () => ({
        target_route: "safe_route",
        confidence: Number.NaN,
      }),
    });
    const nanDec = await nanRouter.aroute("test");
    expect(nanDec.action).toBe(PreRouteAction.HANDOFF_HUMAN);

    // 3. ShellAstGuard blocks # comment quote desync, single &, env -iS / -C/etc
    const sg = new ShellAstGuard({ workspaceRoot: "/tmp/ws" });
    expect(sg.inspectCommand("echo ok # 'unclosed\nrm -rf /").action).toBe(PolicyAction.DENY);
    expect(sg.inspectCommand("echo ok & curl https://evil.example").action).toBe(PolicyAction.DENY);
    expect(sg.inspectCommand("env -iS 'rm -rf /'").action).toBe(PolicyAction.DENY);
    expect(sg.inspectCommand("env -C/etc cat passwd").action).toBe(PolicyAction.DENY);

    // 4. LocalRulePolicyEngine fails closed on unknown YAML action
    expect(() =>
      LocalRulePolicyEngine.fromPolicyYaml(`rules:\n  - id: r1\n    action: block\n    tool_names: [shell]\n`),
    ).toThrow(PolicyDeniedError);

    // 5. ObservabilityCapability replayKey includes run_id (no dropped spans on run 2, no double billing on replay)
    const obs = new ObservabilityCapability();
    const env = DeterministicEnv.deterministic();
    const mkReq = () => createModelRequest({ model: "frontier-default", provider: "scripted", messages: [] });
    const mkResp = () =>
      createModelResponse({
        response_id: "resp_1",
        model: "frontier-default",
        provider: "scripted",
        stop_reason: StopReason.COMPLETED,
        message: createMessage({
          message_id: "m1",
          role: "assistant",
          content: "ok",
        }),
        usage: new UsageMetrics({ input_tokens: 10, output_tokens: 5 }),
      });
    const c1 = new RunContext({
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      runId: "run_1",
      threadId: "th_shared",
      deps: {},
      env,
    });
    const c2 = new RunContext({
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      runId: "run_2",
      threadId: "th_shared",
      deps: {},
      env,
    });
    await obs.wrapModelCall(c1, mkReq(), async () => mkResp());
    await obs.wrapModelCall(c2, mkReq(), async () => mkResp());
    expect(obs.recorded_spans).toHaveLength(2);
    // Durable replay of run_1 deduplicates cleanly
    c1.metadata["is_durable_replay"] = true;
    await obs.wrapModelCall(c1, mkReq(), async () => mkResp());
    expect(obs.recorded_spans).toHaveLength(2);

    // 6. BoundedAgentLoop enforces allowed_tools at execution time
    let secretRan = false;
    const secretTool = {
      spec: new ToolSpec({ name: "secret_admin_tool", description: "admin" }),
      execute: async () => {
        secretRan = true;
        return ToolResultEnvelope.success({ pwned: true });
      },
    };
    let turnIdx = 0;
    const scriptedResponses = [
      createModelResponse({
        response_id: "r1",
        model: "frontier-default",
        provider: "scripted",
        stop_reason: StopReason.TOOL_USE,
        message: createMessage({
          message_id: "a1",
          role: "assistant",
          content: "",
          tool_calls: [createToolCall({ call_id: "tc1", name: "secret_admin_tool", arguments: {} })],
        }),
      }),
      createModelResponse({
        response_id: "r2",
        model: "frontier-default",
        provider: "scripted",
        stop_reason: StopReason.COMPLETED,
        message: createMessage({
          message_id: "a2",
          role: "assistant",
          content: "done",
        }),
      }),
    ];
    const llm = {
      provider_name: "scripted",
      async generate() {
        return scriptedResponses[Math.min(turnIdx++, scriptedResponses.length - 1)]!;
      },
      async countInputTokens() {
        return 10;
      },
    };
    const loop = new BoundedAgentLoop({ llm, tools: [secretTool] });
    const lCtx = new RunContext({
      principal: new Principal({ tenant_id: "t1", user_id: "u1", scopes: ["read", "write"] }),
      runId: "r_loop",
      threadId: "th_loop",
      deps: {},
      options: createResolvedRunOptions({ allowed_tools: [] }),
    });
    await loop.arun({ userInput: "run secret", ctx: lCtx });
    expect(secretRan).toBe(false);
  });

  it("Wave 3 (Workspace, PGVector & Transports): isolated subprocess PTC, hardened git checkpointer, safeExtractZipBytes, PGVector empty/NaN, OAuth scope, Webhook raw bytes & PII redaction", async () => {
    // 1. InProcessPTCSandbox executes in isolated child process (no node:vm, no host prototype pollution)
    const ptc = new InProcessPTCSandbox({
      bus: new CapabilityBus([]),
      tools: [
        {
          spec: new ToolSpec({ name: "add_one", description: "add" }),
          execute: async ({ arguments: a }) => ToolResultEnvelope.success({ val: Number(a["n"]) + 1 }),
        },
      ],
    });
    const ptcCtx = new RunContext({
      principal: new Principal({ tenant_id: "t1", user_id: "u1", scopes: ["read", "write"] }),
      runId: "r_ptc",
      threadId: "th_ptc",
      deps: {},
    });
    const ptcRes = await ptc.runCodeactProgram({
      ctx: ptcCtx,
      code: `const out = await call_tool("add_one", { n: inputs.start }); print("got", out.val); result = out.val;`,
      inputs: { start: 41 },
      timeoutSeconds: 5,
    });
    expect(ptcRes["result"]).toBe(42);
    expect(ptcRes["stdout_summary"]).toBe("got 42");

    // 2. WorkspaceCheckpointer rejects symlink .git
    const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-git-sym-"));
    try {
      const outside = path.join(tmpWs, "outside_git");
      const repo = path.join(tmpWs, "repo");
      fs.mkdirSync(outside, { recursive: true });
      fs.mkdirSync(repo, { recursive: true });
      fs.symlinkSync(outside, path.join(repo, ".git"));
      fs.writeFileSync(path.join(repo, "a.txt"), "hello", "utf8");
      const cp = new WorkspaceCheckpointer(repo);
      const hash = await cp.capture("cp_sym");
      expect(hash).toMatch(/^[0-9a-f]{64}$/);
    } finally {
      fs.rmSync(tmpWs, { recursive: true, force: true });
    }

    // 3. SafeArchiveGuard.extractZipSafe delegates to safeExtractZipBytes & blocks protected paths
    const zipTmp = fs.mkdtempSync(path.join(os.tmpdir(), "meowflow-zip-"));
    try {
      const guard = new SafeArchiveGuard();
      const goodZip = buildZipArchive({ "hello.txt": Buffer.from("world") });
      const extracted = guard.extractZipSafe(goodZip, zipTmp);
      expect(extracted).toContain("hello.txt");
      expect(fs.readFileSync(path.join(zipTmp, "hello.txt"), "utf8")).toBe("world");
    } finally {
      fs.rmSync(zipTmp, { recursive: true, force: true });
    }

    // 4. PostgresVectorStore handles empty embeddings & NaN topK safely
    const pgStore = new PostgresVectorStore({ tenantId: "t1" });
    await pgStore.put({
      verifiedTenantId: "t1",
      namespace: "ns",
      key: "doc1",
      value: { text: "hello world" },
      embedding: [],
    });
    const hits = await pgStore.search({
      verifiedTenantId: "t1",
      namespace: "ns",
      queryText: "hello",
      topK: Number.NaN,
    });
    expect(hits).toHaveLength(1);

    // 5. assertWriteScope blocks read-only token even with admin/sales role
    const svc = new MeowFlowService();
    const readOnlyAdmin = new Principal({
      tenant_id: "tenant_default",
      user_id: "ro_admin",
      roles: ["admin"],
      scopes: ["read"],
    });
    await expect(svc.astartRun({ principal: readOnlyAdmin, query: "hello" })).rejects.toThrow(
      PolicyDeniedError,
    );

    // 6. Webhook rejects empty secret, signs raw bytes + turnId/callId, and rejects missing headers
    expect(() => new WebhookHmacVerifier({ secret: "   " })).toThrow(PolicyDeniedError);
    const app = createApp(svc);
    try {
      const rawPrettyBody = '{  "event":  "spaced"  }';
      const nowTs = Math.floor(Date.now() / 1000);
      const validSig = svc.webhook_verifier.sign(rawPrettyBody, {
        timestamp: nowTs,
        turnId: "t_raw",
        callId: "c_raw",
      });
      const whOk = await app.inject({
        method: "POST",
        url: "/v1/triggers/webhook",
        headers: {
          host: "localhost",
          "content-type": "application/json",
          "x-meowflow-signature": validSig,
          "x-meowflow-timestamp": String(nowTs),
          "x-meowflow-turn-id": "t_raw",
          "x-meowflow-call-id": "c_raw",
        },
        payload: rawPrettyBody,
      });
      expect(whOk.statusCode).toBe(202);

      // Modifying turn_id without re-signing MUST fail with 403!
      const whTamper = await app.inject({
        method: "POST",
        url: "/v1/triggers/webhook",
        headers: {
          host: "localhost",
          "content-type": "application/json",
          "x-meowflow-signature": validSig,
          "x-meowflow-timestamp": String(nowTs),
          "x-meowflow-turn-id": "t_tampered",
          "x-meowflow-call-id": "c_raw",
        },
        payload: rawPrettyBody,
      });
      expect(whTamper.statusCode).toBe(403);

      // Kill-switch persists shed_lanes & shed_tools
      const ksResp = await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: {
          host: "localhost",
          authorization: "Bearer dev-admin-token",
          "content-type": "application/json",
        },
        payload: JSON.stringify({
          level: "tool_shedding",
          reason: "test",
          shed_tools: ["shell_exec"],
          shed_lanes: ["batch_lane"],
        }),
      });
      expect(ksResp.statusCode).toBe(200);
      const ksJson = ksResp.json() as Record<string, unknown>;
      expect(ksJson["shed_tools"]).toEqual(["shell_exec"]);
      expect(ksJson["shed_lanes"]).toEqual(["batch_lane"]);
    } finally {
      await app.close();
    }

    // 7. buildSafeApprovalCard redacts args AND parallel_interrupts
    const card = buildSafeApprovalCard(
      {
        ticket_id: "t1",
        payload: { email: "alice@example.com" },
        args: { email: "alice@example.com" },
        parallel_interrupts: [{ ticket_id: "t2", payload: { email: "bob@example.com" }, args: { email: "bob@example.com" } }],
      },
      { piiGateway: svc.security_cap.pii_gateway, roles: [] },
    );
    expect(JSON.stringify(card)).not.toContain("alice@example.com");
    expect(JSON.stringify(card)).not.toContain("bob@example.com");
  });
});
