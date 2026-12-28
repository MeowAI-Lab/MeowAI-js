import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { OtlpHttpSpanExporter, Rational } from "@meowai/core";
import { describe, expect, it } from "vitest";

import {
  ApplyPatchTool,
  CloudSandboxAdapter,
  ContextCompactionEngine,
  DispatcherStateController,
  DoomLoopDetector,
  DualAuthorityReceiptVerifier,
  DynamicWorkflowRunner,
  FourModeRewindController,
  FourPartSubagentBrief,
  GSSCContextBuilder,
  GatewayResilienceEngine,
  GovernancePolicyEngine,
  HarborIsolatedVerifier,
  HookEngine,
  HookEvent,
  LessonPatternInstinctPromoter,
  LiveTurnControl,
  LocalOSSandboxBackend,
  LocalWorkspaceFS,
  LongHorizonScaffolder,
  LoopDetectedError,
  MultiStageStopVerifier,
  OTelGenAIRecorder,
  PendingStartJournal,
  PerRunBudgetController,
  PermissionMode,
  PermissionTier,
  PinnedKeyRegistry,
  PlanModeController,
  PolicyAction,
  PolicyDeniedError,
  Principal,
  PureHarnessLoop,
  ReceiptVerificationError,
  RestrictedCodeActRunner,
  ShellAstGuard,
  SkillActivateTool,
  SkillCatalog,
  SpillStore,
  StopReason,
  SubagentRunner,
  type ToolProtocol,
  ToolResultEnvelope,
  ToolSpec,
  TransientInfraError,
  UsageMetrics,
  VerifierStatus,
  WorkspaceCheckpointer,
  archiveTranscriptExclusive,
  buildBuiltinAciTools,
  buildMinimalSandboxEnv,
  computeTrajectoryMetrics,
  createMessage,
  createModelResponse,
  generateEd25519KeyPair,
  hasExistingSummary,
  runEntropyDocGardeningCheck,
  sha256Hex,
  signReceipt,
} from "../../src/index.js";
import { ScriptedLLM } from "../../src/testing/scripted.js";

describe("Wave 4 MeowHarness P0-P2: Slim Core Loop, Deduplication & 8 Heavy Vehicles", () => {
  it("supports busy-input LiveTurnControl, 4-mode rewind, prompt_too_long recovery, stage-2 continuation, A-B-A-B loop & OTLP export", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mh-w4-core-"));
    try {
      // 1. LiveTurnControl interrupt vs queue
      const qCtrl = new LiveTurnControl({ busyInputMode: "queue" });
      expect(qCtrl.enqueueBusyInput("follow up later")).toBe("queued");
      expect(qCtrl.is_aborted).toBe(false);
      expect(qCtrl.drainQueuedInputs()).toEqual(["follow up later"]);

      const iCtrl = new LiveTurnControl({ busyInputMode: "interrupt" });
      expect(iCtrl.enqueueBusyInput("stop now")).toBe("interrupted");
      expect(iCtrl.is_aborted).toBe(true);

      // 2. FourModeRewindController (code_only, conversation_only, both, summarize_from)
      const checkpointer = new WorkspaceCheckpointer(tmp);
      fs.writeFileSync(path.join(tmp, "note.txt"), "v1\n", "utf8");
      await checkpointer.capture("cp_v1");
      fs.writeFileSync(path.join(tmp, "note.txt"), "v2\n", "utf8");

      const rewindCtrl = new FourModeRewindController();
      const baseMsgs = [
        createMessage({ message_id: "m1", role: "user", content: "step 1" }),
        createMessage({ message_id: "m2", role: "assistant", content: "ans 1" }),
        createMessage({ message_id: "m3", role: "user", content: "step 2" }),
        createMessage({ message_id: "m4", role: "assistant", content: "ans 2" }),
      ];
      const codeOnly = await rewindCtrl.rewind({
        messages: baseMsgs,
        mode: "code_only",
        checkpointer,
        checkpointId: "cp_v1",
      });
      expect(codeOnly.checkpoint_restored).toBe("cp_v1");
      expect(codeOnly.remaining_messages.length).toBe(4);
      expect(fs.readFileSync(path.join(tmp, "note.txt"), "utf8")).toBe("v1\n");

      const convOnly = await rewindCtrl.rewind({
        messages: baseMsgs,
        mode: "conversation_only",
        targetMessageId: "m2",
      });
      expect(convOnly.rewound_messages).toBe(2);
      expect(convOnly.remaining_messages.map((m) => m.message_id)).toEqual(["m1", "m2"]);

      const summarized = await rewindCtrl.rewind({
        messages: baseMsgs,
        mode: "summarize_from",
        targetMessageId: "m2",
      });
      expect(summarized.summary_added).toBe(true);
      expect(summarized.remaining_messages[2]!.content).toContain("<rewind_summary");

      // 3. PureHarnessLoop prompt_too_long emergency compaction + SessionEnd hook + OTel OTLP export
      let llmCalls = 0;
      const emergencyLlm = {
        provider_name: "mock",
        async countInputTokens() {
          return 100;
        },
        async generate() {
          llmCalls += 1;
          if (llmCalls === 1) {
            throw new TransientInfraError("prompt_too_long: context length exceeded", {
              errorCode: "PROMPT_TOO_LONG",
              statusCode: 413,
            });
          }
          return createModelResponse({
            response_id: `r_${llmCalls}`,
            model: "frontier-default",
            provider: "mock",
            message: createMessage({
              message_id: `a_${llmCalls}`,
              role: "assistant",
              content: "Recovered cleanly after emergency compaction.",
            }),
            stop_reason: StopReason.COMPLETED,
            usage: new UsageMetrics({ input_tokens: 40, output_tokens: 12 }),
          });
        },
      };
      const hooks = new HookEngine();
      let sessionEnded = false;
      hooks.register({
        hookId: "on_end",
        event: HookEvent.SESSION_END,
        handler: () => {
          sessionEnded = true;
          return { exit_code: 0, stderr: "", additional_context: "", updated_input: null, defer: false };
        },
      });
      const otel = new OTelGenAIRecorder();
      const loop = new PureHarnessLoop({
        llm: emergencyLlm,
        hooks,
        otel,
        planMode: new PlanModeController({ mode: PermissionMode.DEFAULT }),
      });
      const principal = new Principal({ tenant_id: "t1", user_id: "u1" });
      const res = await loop.arun({
        userInput: "Run diagnostics",
        principal,
        priorMessages: baseMsgs,
      });
      expect(res.stop_reason).toBe(StopReason.COMPLETED);
      expect(res.events.some((e) => e.event_type === "emergency_compaction")).toBe(true);
      expect(sessionEnded).toBe(true);

      let postedBody = "";
      const exporter = new OtlpHttpSpanExporter({
        endpoint: "http://127.0.0.1:4318",
        serviceName: "meowharness-test",
        fetchImpl: async (_url, init) => {
          postedBody = String(init?.body ?? "");
          return new Response("{}", { status: 200 });
        },
      });
      const exported = await otel.exportToOtlp(exporter);
      expect(Number(exported["exported"])).toBeGreaterThanOrEqual(0);
      if (Number(exported["exported"]) > 0) {
        expect(postedBody).toContain("meowharness-test");
      }

      // 4. GatewayResilienceEngine stage-2 CONTINUATION_PROMPT & bidirectional REFUSAL fallback
      const resilience = new GatewayResilienceEngine({
        enableRefusalFallback: true,
        maxContinuationTurns: 2,
      });
      let stageCalls = 0;
      const contResp = await resilience.executeWithRecovery({
        model: "frontier-default",
        messages: [createMessage({ message_id: "u1", role: "user", content: "write long text" })],
        providerOptions: {},
        maxTokens: 100,
        callFn: async () => {
          stageCalls += 1;
          if (stageCalls === 1) {
            return createModelResponse({
              response_id: "c1",
              model: "frontier-default",
              provider: "mock",
              message: createMessage({ message_id: "mc1", role: "assistant", content: "ignored_stage1" }),
              stop_reason: StopReason.MAX_TOKENS,
              usage: new UsageMetrics({ input_tokens: 10, output_tokens: 100 }),
            });
          }
          if (stageCalls === 2) {
            return createModelResponse({
              response_id: "c2",
              model: "frontier-default",
              provider: "mock",
              message: createMessage({ message_id: "mc2", role: "assistant", content: "Part A + " }),
              stop_reason: StopReason.MAX_TOKENS,
              usage: new UsageMetrics({ input_tokens: 10, output_tokens: 200 }),
            });
          }
          return createModelResponse({
            response_id: "c3",
            model: "frontier-default",
            provider: "mock",
            message: createMessage({ message_id: "mc3", role: "assistant", content: "Part B" }),
            stop_reason: StopReason.COMPLETED,
            usage: new UsageMetrics({ input_tokens: 20, output_tokens: 50 }),
          });
        },
      });
      expect(contResp.message.content).toBe("Part A + Part B");

      let refCalls = 0;
      const refResp = await resilience.executeWithRecovery({
        model: "frontier-default",
        messages: [createMessage({ message_id: "u2", role: "user", content: "test refusal" })],
        providerOptions: { cache_control: { type: "ephemeral" } },
        maxTokens: 100,
        callFn: async (m) => {
          refCalls += 1;
          if (refCalls === 1) {
            return createModelResponse({
              response_id: "rf1",
              model: m,
              provider: "anthropic",
              message: createMessage({ message_id: "mrf1", role: "assistant", content: "cannot" }),
              stop_reason: StopReason.REFUSAL,
              usage: new UsageMetrics({ input_tokens: 10, output_tokens: 5 }),
            });
          }
          return createModelResponse({
            response_id: "rf2",
            model: m,
            provider: "openai",
            message: createMessage({ message_id: "mrf2", role: "assistant", content: "fallback ok" }),
            stop_reason: StopReason.COMPLETED,
            usage: new UsageMetrics({ input_tokens: 10, output_tokens: 5 }),
          });
        },
      });
      expect(refResp.model).toBe("fallback-frontier");
      expect(refResp.message.content).toBe("fallback ok");

      // 5. DoomLoopDetector A-B-A-B cycle (4 calls soft warning -> 6 calls hard break)
      const detector = new DoomLoopDetector({ softRepeat: 3, hardRepeat: 5 });
      expect(detector.observeTool({ toolName: "read_a", arguments: { x: 1 }, isError: false })).toBeNull();
      expect(detector.observeTool({ toolName: "read_b", arguments: { x: 2 }, isError: false })).toBeNull();
      expect(detector.observeTool({ toolName: "read_a", arguments: { x: 1 }, isError: false })).toBeNull();
      const soft = detector.observeTool({ toolName: "read_b", arguments: { x: 2 }, isError: false });
      expect(soft).toContain("LOOP_WARNING");
      detector.observeTool({ toolName: "read_a", arguments: { x: 1 }, isError: false });
      expect(() =>
        detector.observeTool({ toolName: "read_b", arguments: { x: 2 }, isError: false }),
      ).toThrow(LoopDetectedError);

      // Final-step wrap-up check on PerRunBudgetController
      const b = new PerRunBudgetController({ maxSteps: 3 });
      expect(b.isInWrapUpWindow()).toBe(false);
      b.steps_used = 2;
      expect(b.isInWrapUpWindow()).toBe(true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("delivers Vehicle 1A/1B ACI tools, ApplyPatch, mutual exclusion, in-process restricted CodeAct & zero-credential sandbox isolation", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mh-w4-aci-"));
    try {
      const wfs = new LocalWorkspaceFS(tmp);
      fs.writeFileSync(path.join(tmp, "app.ts"), "export const v = 1;\nexport const ok = true;\n", "utf8");
      const gptTools = buildBuiltinAciTools({ fs: wfs, modelName: "gpt-4.1" });
      const claudeTools = buildBuiltinAciTools({ fs: wfs, modelName: "claude-sonnet-4" });
      expect(gptTools.map((t) => t.spec.name)).toContain("apply_patch");
      expect(gptTools.map((t) => t.spec.name)).not.toContain("edit_file");
      expect(claudeTools.map((t) => t.spec.name)).toContain("edit_file");
      expect(claudeTools.map((t) => t.spec.name)).not.toContain("apply_patch");

      const principal = new Principal({ tenant_id: "t1", user_id: "eng", scopes: ["read", "write"] });
      const patchTool = gptTools.find((t) => t instanceof ApplyPatchTool) as ApplyPatchTool;
      // Read-before-Write is strictly enforced by ApplyPatchTool
      await wfs.readFile("app.ts");
      const diff = [
        "--- a/app.ts",
        "+++ b/app.ts",
        "@@ -1,2 +1,2 @@",
        "-export const v = 1;",
        "+export const v = 2;",
        " export const ok = true;",
      ].join("\n");
      const patchRes = await patchTool.execute({
        arguments: { path: "app.ts", unified_diff: diff },
        principal,
      });
      expect(patchRes.ok).toBe(true);
      expect(fs.readFileSync(path.join(tmp, "app.ts"), "utf8")).toContain("export const v = 2;");

      // RestrictedCodeActRunner routes 100% through unified governance spine and blocks host globals
      const echoTool: ToolProtocol = {
        spec: new ToolSpec({
          name: "echo_val",
          description: "Echo input",
          input_schema: {
            type: "object",
            properties: { v: { type: "number" } },
            required: ["v"],
            additionalProperties: false,
          },
          permission_tier: PermissionTier.L0_READ,
        }),
        async execute({ arguments: args }) {
          return ToolResultEnvelope.success({ doubled: Number(args["v"]) * 2 });
        },
      };
      const loop = new PureHarnessLoop({
        llm: new ScriptedLLM([]),
        tools: [echoTool],
      });
      const codeAct = new RestrictedCodeActRunner({
        tools: [echoTool],
        governedExecutor: (call, tool, p, surface, idem) =>
          loop.executeGovernedTool(call, tool, p, surface, idem),
      });
      const caOk = await codeAct.execute({
        code: "const r = await callTool('echo_val', { v: inputs.n }); return r.data.doubled + 1;",
        principal,
        inputs: { n: 20 },
      });
      expect(caOk.ok).toBe(true);
      expect(caOk.result).toBe(41);
      expect(caOk.tool_calls_executed).toBe(1);

      await expect(
        codeAct.execute({ code: "return process.env.OPENAI_API_KEY;", principal }),
      ).rejects.toThrow(PolicyDeniedError);

      // Zero-credential sandbox negative test
      process.env["TEST_TOP_SECRET_CRED"] = "sk-live-never-leak-999";
      try {
        const minEnv = buildMinimalSandboxEnv(tmp);
        expect(minEnv["TEST_TOP_SECRET_CRED"]).toBeUndefined();
        expect(Object.keys(minEnv).sort()).toEqual(["HOME", "LANG", "LC_ALL", "PATH"]);
      } finally {
        delete process.env["TEST_TOP_SECRET_CRED"];
      }

      // LocalOSSandboxBackend artifact export + CloudSandboxAdapter journal & fail-closed
      const localSb = new LocalOSSandboxBackend({ workspaceRoot: tmp });
      const artBytes = await localSb.exportArtifact("app.ts");
      expect(Buffer.from(artBytes).toString("utf8")).toContain("export const v = 2;");

      const journal = new PendingStartJournal(path.join(tmp, "journal"));
      const cloudSb = new CloudSandboxAdapter({
        provider: "e2b",
        sandboxId: "e2b_test_1",
        journal,
        artifactFetcher: async () => new Uint8Array(Buffer.from("cloud-artifact")),
      });
      await cloudSb.reset();
      expect(journal.listOrphansSync().length).toBe(1);
      await expect(cloudSb.execShell(["echo", "hi"])).rejects.toThrow(PolicyDeniedError);
      expect(Buffer.from(await cloudSb.exportArtifact("out.txt")).toString("utf8")).toBe(
        "cloud-artifact",
      );
      await cloudSb.close();
      expect(journal.listOrphansSync().length).toBe(0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("delivers Vehicle 2/3 GSSC 6 drawers, disk TTL spill, wx archive, 12-event HookEngine JSON loader, SQLite replay block & dual-mode PlanMode", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mh-w4-gov-"));
    try {
      // 1. GSSC 6 drawers + disk TTL spill + wx transcript archive + <original_question>
      const gssc = new GSSCContextBuilder().build({
        system_rules: "Static system constitution.",
        repo_map: "src/app.ts: function main()",
        active_plan: "1. Read file 2. Patch",
        skills_and_memory: "Skill: audit",
        evidence_handles: "chunk://1",
        conversation: [createMessage({ message_id: "u1", role: "user", content: "Fix bug X" })],
      });
      expect(gssc.map((m) => m.message_id)).toEqual([
        "gssc_system_rules",
        "gssc_repo_map",
        "gssc_active_plan",
        "gssc_skills_and_memory",
        "gssc_evidence_handles",
        "u1",
      ]);

      const spill = new SpillStore({ spillDir: path.join(tmp, ".task_outputs"), ttlSeconds: 10 });
      const spilled = spill.spill("x".repeat(500));
      expect(typeof spilled["path"]).toBe("string");
      expect(fs.existsSync(String(spilled["path"]))).toBe(true);
      expect(spill.sweepExpired({ nowEpochSeconds: Date.now() / 1000 + 3600 })).toBe(1);

      const archPath = archiveTranscriptExclusive({
        workspaceRoot: tmp,
        sessionId: "sess_wx",
        messages: gssc,
        archiveName: "fixed.jsonl",
      });
      expect(fs.existsSync(archPath)).toBe(true);
      expect(() =>
        archiveTranscriptExclusive({
          workspaceRoot: tmp,
          sessionId: "sess_wx",
          messages: gssc,
          archiveName: "fixed.jsonl",
        }),
      ).toThrow();

      const comp = new ContextCompactionEngine();
      const compacted = comp.compactHistorySidecar(gssc, { summaryId: "s1" });
      expect(hasExistingSummary(compacted)).toBe(true);
      expect(compacted.some((m) => m.content.includes("<original_question>Fix bug X</original_question>"))).toBe(
        true,
      );
      expect(comp.cache_monitor.checkPrefixBytes("prefix-v1")).toBe(false);
      expect(comp.cache_monitor.checkPrefixBytes("prefix-v2")).toBe(true);

      // 2. 12-event HookEngine.loadFromJson (command + prompt engines)
      const hookEngine = new HookEngine();
      const loaded = hookEngine.loadFromJson(
        {
          hooks: [
            {
              id: "cmd_ok",
              event: HookEvent.NOTIFICATION,
              type: "command",
              argv: [
                process.execPath,
                "-e",
                "process.stdout.write(JSON.stringify({ additional_context: 'cmd_ran' }))",
              ],
            },
            {
              id: "prompt_gate",
              event: HookEvent.PRE_TOOL_USE,
              type: "prompt",
              prompt: "Verify safe read",
            },
          ],
        },
        {
          promptEvaluator: async (_prompt, payload) => ({
            allow: payload["tool_name"] !== "forbidden_tool",
            reason: "blocked by prompt hook",
            additional_context: "prompt_ok",
          }),
        },
      );
      expect(loaded).toBe(2);
      const nOut = await hookEngine.dispatch(HookEvent.NOTIFICATION, { msg: "hi" });
      expect(nOut[0]!.additional_context).toBe("cmd_ran");
      const pOut = await hookEngine.dispatch(HookEvent.PRE_TOOL_USE, { tool_name: "read_file" });
      expect(pOut[0]!.additional_context).toBe("prompt_ok");
      await expect(
        hookEngine.dispatch(HookEvent.PRE_TOOL_USE, { tool_name: "forbidden_tool" }),
      ).rejects.toThrow();

      // 3. SQLite persistent DualAuthorityReceiptVerifier replay block across restarts
      const approverKeys = generateEd25519KeyPair();
      const agentKeys = generateEd25519KeyPair();
      const reg = new PinnedKeyRegistry({
        approverKeys: { k_app: approverKeys.publicKey },
        agentKeys: { k_agt: agentKeys.publicKey },
      });
      const now = new Date();
      const digest = sha256Hex({ tool_name: "deploy", arguments: { env: "prod" } });
      const approval = signReceipt({
        privateKey: approverKeys.privateKey,
        receiptType: "human.approval.v1",
        receiptId: "rcpt_app_1",
        keyId: "k_app",
        policyVersion: "1.0",
        actionDigest: digest,
        idempotencyKey: "idem_durable_1",
        issuedAtUtc: now,
      });
      const action = signReceipt({
        privateKey: agentKeys.privateKey,
        receiptType: "agent.action.v1",
        receiptId: "rcpt_act_1",
        keyId: "k_agt",
        policyVersion: "1.0",
        actionDigest: digest,
        idempotencyKey: "idem_durable_1",
        issuedAtUtc: now,
        parentApprovalRef: "rcpt_app_1",
      });
      const dbPath = path.join(tmp, "receipts.db");
      const v1 = new DualAuthorityReceiptVerifier({ registry: reg, sqlitePath: dbPath });
      v1.verifyAndConsume({ approval, action, toolName: "deploy", arguments: { env: "prod" } });
      v1.close();

      // Brand-new verifier instance backed by the same SQLite DB MUST still block replay!
      const v2 = new DualAuthorityReceiptVerifier({ registry: reg, sqlitePath: dbPath });
      try {
        expect(() =>
          v2.verifyAndConsume({ approval, action, toolName: "deploy", arguments: { env: "prod" } }),
        ).toThrow(ReceiptVerificationError);
      } finally {
        v2.close();
      }

      // 4. Dangerous git commands hard-denied & dual-mode PlanModeController KV-cache prefix preservation
      const shellGuard = new ShellAstGuard();
      expect(shellGuard.inspectCommand("git reset --hard").action).toBe(PolicyAction.DENY);
      expect(shellGuard.inspectCommand("git checkout -- .").action).toBe(PolicyAction.DENY);
      expect(shellGuard.inspectCommand("git clean -fd").action).toBe(PolicyAction.DENY);

      const pmPreserve = new PlanModeController({
        mode: PermissionMode.PLAN,
        preserveStaticToolPrefix: true,
      });
      const roSpec = new ToolSpec({ name: "read_file", description: "read", permission_tier: PermissionTier.L0_READ });
      const wrSpec = new ToolSpec({
        name: "edit_file",
        description: "write",
        permission_tier: PermissionTier.L1_REVERSIBLE_WRITE,
        mutates_workspace: true,
      });
      expect(pmPreserve.filterToolsForMode([roSpec, wrSpec]).map((t) => t.name)).toEqual([
        "read_file",
        "edit_file",
      ]);
      const policy = new GovernancePolicyEngine();
      await expect(
        policy.authorizeTool({
          spec: wrSpec,
          arguments: {},
          principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
          mode: PermissionMode.PLAN,
        }),
      ).rejects.toThrow(PolicyDeniedError);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("delivers Vehicle 4/5/6 Skills L2-L3, scaffolding, doc gardening, SubagentRunner, DynamicWorkflowRunner, Harbor missing-report=fail, Promoter & K8s DNS policy", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mh-w4-ext-"));
    try {
      // 1. Skills L2 + L3 reference + L3 script + SkillActivateTool
      const skDir = path.join(tmp, "skills", "code_audit");
      fs.mkdirSync(path.join(skDir, "references"), { recursive: true });
      fs.mkdirSync(path.join(skDir, "scripts"), { recursive: true });
      fs.writeFileSync(
        path.join(skDir, "SKILL.md"),
        [
          "---",
          "name: code_audit",
          "description: 'USE FOR: static audits. DO NOT USE FOR: deployments.'",
          "allowed-tools: [read_file, grep_search]",
          "context: fork",
          "---",
          "Always verify invariants.",
        ].join("\n"),
        "utf8",
      );
      fs.writeFileSync(path.join(skDir, "references", "checklist.md"), "# Checklist\n- Ok\n", "utf8");
      fs.writeFileSync(
        path.join(skDir, "scripts", "check.mjs"),
        "process.stdout.write('L3_SCRIPT_OK\\n');\n",
        "utf8",
      );
      const catalog = new SkillCatalog(path.join(tmp, "skills"));
      catalog.discover();
      expect(catalog.readLevel3Reference("code_audit", "checklist.md")).toContain("# Checklist");
      const l3Out = await catalog.runLevel3Script("code_audit", "check.mjs");
      expect(l3Out["exit_code"]).toBe(0);
      expect(String(l3Out["stdout"])).toContain("L3_SCRIPT_OK");

      const actTool = new SkillActivateTool(catalog);
      const actRes = await actTool.execute({
        arguments: { name: "code_audit" },
        principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      });
      expect(actRes.ok).toBe(true);
      expect((actRes.data as Record<string, unknown>)["context_fork"]).toBe(true);

      // 2. LongHorizonScaffolder & Entropy Doc Gardening
      const scaffolder = new LongHorizonScaffolder();
      const initRes = scaffolder.initWorkspace(path.join(tmp, "proj"), { projectName: "demo" });
      expect(initRes.files_created).toEqual([
        "init.sh",
        "features.json",
        "progress.txt",
        "PLANS.md",
      ]);
      const smokeRes = await scaffolder.runSmoke(path.join(tmp, "proj"));
      expect(smokeRes["passed"]).toBe(true);

      const repoRoot = path.resolve(import.meta.dirname, "../..");
      const docRep = runEntropyDocGardeningCheck(repoRoot);
      expect(docRep.healthy).toBe(true);
      expect(docRep.agents_md_lines).not.toBeNull();
      expect(docRep.agents_md_lines!).toBeLessThanOrEqual(100);

      // 3. FourPartSubagentBrief + SubagentRunner + DynamicWorkflowRunner + DispatcherStateController
      const brief = new FourPartSubagentBrief({
        objective: "Audit module",
        outputFormat: "JSON list",
        toolGuidance: "Use read_file only",
        boundaries: "Never mutate files",
      });
      expect(brief.render()).toContain("## Objective");
      const hooks = new HookEngine();
      const hookEvents: string[] = [];
      hooks.register({
        hookId: "sub_start",
        event: HookEvent.SUBAGENT_START,
        handler: () => {
          hookEvents.push("start");
          return { exit_code: 0, stderr: "", additional_context: "", updated_input: null, defer: false };
        },
      });
      hooks.register({
        hookId: "sub_stop",
        event: HookEvent.SUBAGENT_STOP,
        handler: () => {
          hookEvents.push("stop");
          return { exit_code: 0, stderr: "", additional_context: "", updated_input: null, defer: false };
        },
      });
      const subRunner = new SubagentRunner({
        hooks,
        executor: async (ctx, mode) => ({
          tools: ctx.tools.map((t) => t.name),
          mode,
          depth: ctx.child_principal.delegation_depth,
        }),
      });
      const subOut = await subRunner.run({
        parentPrincipal: new Principal({ tenant_id: "t1", user_id: "u1" }),
        availableTools: [
          new ToolSpec({ name: "read_file", description: "read" }),
          new ToolSpec({ name: "check_inbox", description: "host only" }),
          new ToolSpec({ name: "remove_worktree", description: "host only" }),
          new ToolSpec({ name: "spawn_subagent", description: "no recursion" }),
        ],
        brief,
        requestedPermissionMode: PermissionMode.BYPASS_PERMISSIONS,
      });
      expect("output" in subOut).toBe(true);
      if ("output" in subOut) {
        expect(subOut.permission_mode).toBe(PermissionMode.DONT_ASK);
        expect(subOut.output["tools"]).toEqual(["read_file"]);
      }
      expect(hookEvents).toEqual(["start", "stop"]);

      let sideEffectExecs = 0;
      const wfRunner = new DynamicWorkflowRunner(path.join(tmp, "wf_journal"));
      const steps = [
        {
          step_id: "s1",
          run: async () => {
            sideEffectExecs += 1;
            return { value: 42 };
          },
        },
      ];
      await wfRunner.runSteps("wf_1", steps);
      await wfRunner.runSteps("wf_1", steps);
      expect(sideEffectExecs).toBe(1);

      const disp = new DispatcherStateController({ maxConcurrency: 1 });
      disp.start();
      expect(disp.acquireJob("j1")).toBe(true);
      expect(disp.acquireJob("j2")).toBe(false);
      disp.beginDrain();
      disp.releaseJob("j1");
      expect(disp.state).toBe("stopped");

      // 4. HarborIsolatedVerifier (missing-report = fail-closed) + MultiStageStopVerifier + Promoter + K8s DNS check
      const badScript = path.join(tmp, "no_report.mjs");
      fs.writeFileSync(badScript, "process.exit(0);\n", "utf8");
      const harborFail = new HarborIsolatedVerifier({
        verifierScript: badScript,
        workdir: tmp,
        reportPath: path.join(tmp, "missing_report.json"),
      });
      const hfRes = await harborFail.verify({ workspaceMutated: true, messages: [], context: {} });
      expect(hfRes.passed).toBe(false);
      expect(hfRes.summary).toContain("VERIFIER_REPORT_MISSING_FAIL_CLOSED");

      const okScript = path.join(tmp, "ok_report.mjs");
      fs.writeFileSync(
        okScript,
        "import fs from 'node:fs'; fs.writeFileSync(process.env.VERIFIER_REPORT_PATH, JSON.stringify({ passed: true }));\n",
        "utf8",
      );
      const multi = new MultiStageStopVerifier({
        workspaceRoot: repoRoot,
        harborVerifier: new HarborIsolatedVerifier({
          verifierScript: okScript,
          workdir: tmp,
          reportPath: path.join(tmp, "ok_report.json"),
        }),
        checkDocGardening: true,
        requireOnlyWhenMutated: true,
      });
      const mRes = await multi.verify({ workspaceMutated: true, messages: [], context: {} });
      expect(mRes.passed).toBe(true);
      expect(mRes.status).toBe(VerifierStatus.ACHIEVED);

      const promoter = new LessonPatternInstinctPromoter();
      promoter.recordLesson({
        category: "patch",
        patternKey: "read_before_write",
        fixGuidance: "Always read file before edit",
        confidence: 0.7,
      });
      promoter.recordLesson({
        category: "patch",
        patternKey: "read_before_write",
        fixGuidance: "Always read file before edit",
        confidence: 0.2,
      });
      expect(promoter.promoteEligiblePatterns({ minOccurrences: 2 }).length).toBe(1);
      expect(promoter.promoteToInstincts({ minConfidence: 0.8 }).length).toBe(1);
      expect(
        computeTrajectoryMetrics({
          expectedTools: ["read_file", "edit_file"],
          actualTools: ["read_file", "edit_file"],
          maxSteps: 6,
          actualSteps: 2,
        }).tool_call_f1,
      ).toBe(1.0);

      // K8s NetworkPolicy port 53 egress tightened to kube-system + kube-dns
      const k8sYaml = fs.readFileSync(path.join(repoRoot, "deploy", "k8s.yaml"), "utf8");
      expect(k8sYaml).toContain("kubernetes.io/metadata.name: kube-system");
      expect(k8sYaml).toContain("k8s-app: kube-dns");
      expect(Rational.of(1, 2).toNumber()).toBe(0.5);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
