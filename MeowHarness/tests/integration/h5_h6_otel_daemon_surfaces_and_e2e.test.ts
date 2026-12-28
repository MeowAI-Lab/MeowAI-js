/**
 * H5 & H6 tests: OTel 7 invariants, Daemon/ToolOffload, REST/SSE/ACP/MCP, Browser, Eval Flywheel & PlanMode/Verifier E2E.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { Rational } from "@meowai/core";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import {
  AlwaysOnDaemon,
  AsyncDaemonInbox,
  DeterministicEnv,
  DualCdpDomainGuard,
  DualPerspectiveJudge,
  EventSourcedTranscriptStore,
  type EvidenceItem,
  LocalWorkspaceFS,
  MandatoryVerifierGate,
  MeowHarnessService,
  MeowRagEvidenceTool,
  ModelContextHandleRegistry,
  OTelGenAIRecorder,
  PermissionMode,
  PermissionTier,
  PlanModeController,
  PolicyDeniedError,
  Principal,
  PureHarnessLoop,
  RepoMapBuilder,
  ScriptedLLM,
  StopReason,
  TailSampler,
  ToolOffloadManager,
  type ToolProtocol,
  ToolResultEnvelope,
  ToolSpec,
  UsageMetrics,
  WorkspaceCheckpointer,
  activeSpanId,
  cohensKappa,
  createEvidenceItem,
  createGenAISpan,
  createMessage,
  createModelResponse,
  createToolCall,
  cropAbsolutePixelBox,
  honestyGap,
  isRealBrowserSuccess,
  macroSuspectScore,
  passAtK,
  passPowK,
  ratchetKeepOrRevert,
  redactTelemetry,
  runBoundedEval,
  sanitizeMetricLabel,
  shouldAlertSpan,
  truncateAxTree8020,
  withActiveSpan,
} from "../../src/index.js";
import { runCli } from "../../src/cli.js";
import { buildMcpServer } from "../../src/mcp-entry.js";
import { createApp } from "../../src/server-entry.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "../..");

class FixtureReadTool implements ToolProtocol {
  public readonly spec = new ToolSpec({
    name: "read_file",
    description: "Read a workspace file.",
    input_schema: {
      type: "object",
      properties: { path: { type: "string" } },
      required: ["path"],
      additionalProperties: false,
    },
    permission_tier: PermissionTier.L0_READ,
  });

  public constructor(private readonly localFs: LocalWorkspaceFS) {}

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    return ToolResultEnvelope.success({
      content: await this.localFs.readFile(String(options.arguments["path"])),
    });
  }
}

class FixtureEditTool implements ToolProtocol {
  public readonly spec = new ToolSpec({
    name: "edit_file",
    description: "Exact unique search/replace edit on a previously read file.",
    input_schema: {
      type: "object",
      properties: {
        path: { type: "string" },
        old_text: { type: "string" },
        new_text: { type: "string" },
      },
      required: ["path", "old_text", "new_text"],
      additionalProperties: false,
    },
    permission_tier: PermissionTier.L2_HIGH_RISK_WRITE,
    mutates_workspace: true,
  });

  public constructor(private readonly localFs: LocalWorkspaceFS) {}

  public async execute(options: {
    arguments: Record<string, unknown>;
    principal: Principal;
    idempotencyKey?: string | null;
  }): Promise<ToolResultEnvelope> {
    const out = await this.localFs.editFile(
      String(options.arguments["path"]),
      String(options.arguments["old_text"]),
      String(options.arguments["new_text"]),
    );
    return ToolResultEnvelope.success(out);
  }
}

function verifyQuotaModule(workspaceRoot: string): readonly [boolean, string, string] {
  const target = path.join(workspaceRoot, "quota_guard.js");
  const code = fs.readFileSync(target, "utf8");
  const sandbox: Record<string, unknown> = {};
  vm.runInNewContext(code, sandbox, { filename: target });
  const fn = sandbox["clampQuota"];
  if (typeof fn !== "function") {
    return [false, "clampQuota missing", "Define function clampQuota(value)."];
  }
  const rNeg = (fn as (v: number) => number)(-5);
  if (rNeg !== 0) {
    return [false, `clampQuota(-5)=${rNeg}, expected 0`, "Clamp negatives to 0."];
  }
  const rHigh = (fn as (v: number) => number)(150);
  if (rHigh !== 100) {
    return [false, `clampQuota(150)=${rHigh}, expected 100`, "Set upper bound to 100."];
  }
  const rMid = (fn as (v: number) => number)(42);
  if (rMid !== 42) {
    return [false, `clampQuota(42)=${rMid}, expected 42`, "Preserve in-range values."];
  }
  return [true, "All 3 quota clamp assertions passed.", ""];
}

describe("H5 & H6 OTel invariants, Daemon, REST/SSE/ACP/MCP, Browser, Eval Flywheel & E2E", () => {
  it("enforces OTel GenAI 7 invariants, Daemon/ToolOffload & Browser slot", async () => {
    // 1. OTel GenAI 7 invariants
    expect(
      sanitizeMetricLabel("invented_tool", { allowlist: new Set(["read_file"]) }),
    ).toBe("unknown_hallucinated");

    const streamSp = createGenAISpan({
      trace_id: "t",
      span_id: "s",
      operation_name: "chat",
      status: "UNSET",
      is_streaming: true,
      attributes: { "gen_ai.response.finish_reason": StopReason.COMPLETED },
    });
    expect(shouldAlertSpan(streamSp)).toBe(false);
    expect(
      shouldAlertSpan(
        createGenAISpan({
          ...streamSp,
          attributes: { "gen_ai.response.finish_reason": StopReason.MAX_TOKENS },
        }),
      ),
    ).toBe(true);

    const otel = new OTelGenAIRecorder({
      billingSide: "SERVER",
      sampler: new TailSampler({ normalRate: 0.0 }),
    });
    expect(
      otel.record(
        createGenAISpan({
          trace_id: "t",
          span_id: "s1",
          operation_name: "chat",
          billing_side: "SERVER",
          cost_usd: "1/10",
        }),
        { replayKey: "rk1" },
      ),
    ).toBe(true);
    expect(
      otel.record(
        createGenAISpan({
          trace_id: "t",
          span_id: "s1",
          operation_name: "chat",
          billing_side: "SERVER",
          cost_usd: "1/10",
        }),
        { replayKey: "rk1" },
      ),
    ).toBe(false);
    otel.record(
      createGenAISpan({
        trace_id: "t",
        span_id: "s2",
        operation_name: "chat",
        billing_side: "CLIENT",
        cost_usd: "1/10",
      }),
    );
    otel.completed_tasks = 2;
    expect(otel.total_billed_usd.equals(Rational.of(1, 10))).toBe(true);
    expect(otel.usd_per_completed_task.equals(Rational.of(1, 20))).toBe(true);
    expect(
      String(
        redactTelemetry(`data:image/png;base64,${"A".repeat(160)}`, {
          contentMode: "metadata_only",
        }),
      ),
    ).not.toContain("AAAA");

    const spanWorker = async (sid: string): Promise<string | null> =>
      withActiveSpan(sid, async () => {
        await new Promise((r) => setTimeout(r, 10));
        return activeSpanId();
      });
    expect(await Promise.all([spanWorker("sA"), spanWorker("sB")])).toEqual(["sA", "sB"]);

    // 2. Optional Always-On Daemon + ToolOffloadManager (<task_notification>, never reuses tool_use_id)
    const daemon = new AlwaysOnDaemon({ serverCredentialsConfigured: false });
    expect(daemon.tickHeartbeat()["tick"]).toBe(1);
    expect(
      daemon.triggerCronJob({ jobId: "lint", tier: PermissionTier.L0_READ })["dry_run"],
    ).toBe(true);
    expect(() =>
      daemon.triggerCronJob({ jobId: "lint", tier: PermissionTier.L0_READ, dryRun: false }),
    ).toThrow(/CRON_MISSING_CREDS|credentials/);
    expect(() =>
      daemon.triggerCronJob({ jobId: "bad", tier: PermissionTier.L2_HIGH_RISK_WRITE }),
    ).toThrow(/L2_HIGH_RISK_WRITE/);

    const inbox = new AsyncDaemonInbox();
    const offloader = new ToolOffloadManager({ inbox, offloadThresholdSeconds: 0.02 });
    const offRes = await offloader.runOrOffload({
      taskId: "bg_1",
      toolName: "run_suite",
      coroFn: async () => {
        await new Promise((r) => setTimeout(r, 60));
        return "slow_done";
      },
    });
    expect(offRes["offloaded"]).toBe(true);
    const notifs = await inbox.waitAndDrain({ timeoutSeconds: 1.0 });
    expect(notifs).toHaveLength(1);
    expect(String(notifs[0]!["notification"])).toContain("<task_notification");

    // Rejected coro in ToolOffloadManager rejects cleanly without leaking long timer
    const rejectOffloader = new ToolOffloadManager({ inbox, offloadThresholdSeconds: 10.0 });
    await expect(
      rejectOffloader.runOrOffload({
        taskId: "bg_fail",
        toolName: "failing_tool",
        coroFn: async () => {
          throw new Error("boom_fast");
        },
      }),
    ).rejects.toThrow(/boom_fast/);

    // 3. Optional Browser/Vision slot
    const ax = truncateAxTree8020(
      Array.from({ length: 100 }, (_, i) => `node_${i}`),
      { maxLines: 10 },
    );
    expect(ax[0]).toBe("node_0");
    expect(ax[ax.length - 1]).toBe("node_99");
    expect(
      isRealBrowserSuccess({ htmlOrText: "Please verify you are human (Cloudflare)" }),
    ).toBe(false);
    expect(
      cropAbsolutePixelBox({
        imageWidth: 1000,
        imageHeight: 800,
        x1: 10,
        y1: 10,
        x2: 200,
        y2: 200,
      }),
    ).toEqual([10, 10, 200, 200]);
    expect(() =>
      new DualCdpDomainGuard(["docs.example.org"]).assertNavigationAllowed("evil.example"),
    ).toThrow(PolicyDeniedError);
  });

  it("drives REST/SSE/ACP/OAuth, DNS rebinding guard, MCP InMemoryClient & headless CLI -p", async () => {
    const svc = new MeowHarnessService();
    const app = createApp(svc);
    const engH = { authorization: "Bearer dev-eng-token" };
    const admH = { authorization: "Bearer dev-admin-token" };

    try {
      expect(
        (await app.inject({ method: "GET", url: "/.well-known/oauth-protected-resource" }))
          .statusCode,
      ).toBe(200);
      expect(
        (await app.inject({ method: "GET", url: "/acp/manifest" })).json()["protocol"],
      ).toBe("acp/1.0");
      expect(
        (await app.inject({ method: "GET", url: "/health", headers: { host: "evil.rebind" } }))
          .statusCode,
      ).toBe(403);
      expect(
        (
          await app.inject({
            method: "GET",
            url: "/v1/sessions",
            headers: { authorization: "Bearer bad-aud-token" },
          })
        ).statusCode,
      ).toBe(403);

      const r = await app.inject({
        method: "POST",
        url: "/v1/runs",
        headers: engH,
        payload: { prompt: "Audit policy module", mode: "plan" },
      });
      expect(r.statusCode).toBe(200);
      const runBody = r.json() as Record<string, string>;
      const rid = runBody["run_id"]!;
      const sid = runBody["session_id"]!;

      const sse = await app.inject({
        method: "GET",
        url: `/v1/runs/${rid}/stream`,
        headers: { ...engH, "last-event-id": "1" },
      });
      expect(sse.headers["x-accel-buffering"]).toBe("no");
      expect(sse.body).toContain(": ping");
      expect(sse.body).toContain("event: completed");

      expect(
        (
          await app.inject({
            method: "POST",
            url: `/v1/runs/${rid}/steer`,
            headers: engH,
            payload: { instruction: "Focus on quota limit" },
          })
        ).statusCode,
      ).toBe(200);

      const forked = await app.inject({
        method: "POST",
        url: `/v1/sessions/${sid}/fork`,
        headers: engH,
      });
      expect(forked.json()["session_id"]).not.toBe(sid);

      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            headers: engH,
            payload: { level: "global_kill" },
          })
        ).statusCode,
      ).toBe(403);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/admin/kill-switch",
            headers: admH,
            payload: { level: "global_kill" },
          })
        ).statusCode,
      ).toBe(200);
      expect(
        (
          await app.inject({
            method: "POST",
            url: "/v1/runs",
            headers: engH,
            payload: { prompt: "blocked" },
          })
        ).statusCode,
      ).toBe(403);
      await app.inject({
        method: "POST",
        url: "/v1/admin/kill-switch",
        headers: admH,
        payload: { level: "normal" },
      });

      // MCP Server via InMemoryTransport
      const mcpServer = buildMcpServer(svc);
      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
      const mcpClient = new Client({ name: "test-client", version: "1.0.0" });
      await mcpServer.connect(serverTransport);
      await mcpClient.connect(clientTransport);
      try {
        const res = await mcpClient.callTool({ name: "harness_list_sessions", arguments: {} });
        const content = res.content as Array<{ type: string; text: string }>;
        const sessions = JSON.parse(content[0]!.text) as unknown[];
        expect(sessions.length).toBeGreaterThanOrEqual(2);

        // harness_start_run MUST reject invalid mode enum values (prevents PlanMode bypass)
        const badModeRes = await mcpClient.callTool({
          name: "harness_start_run",
          arguments: { prompt: "bypass attempt", mode: "not_a_valid_mode" },
        });
        expect(badModeRes.isError).toBe(true);
        const badContent = badModeRes.content as Array<{ type: string; text: string }>;
        expect(badContent[0]!.text).toMatch(/Invalid (enum value|option)/);
        const afterSessionsRes = await mcpClient.callTool({
          name: "harness_list_sessions",
          arguments: {},
        });
        const afterSessions = JSON.parse(
          (afterSessionsRes.content as Array<{ type: string; text: string }>)[0]!.text,
        ) as unknown[];
        expect(afterSessions).toHaveLength(sessions.length);
      } finally {
        await mcpClient.close();
        await mcpServer.close();
      }
    } finally {
      await app.close();
    }

    // Headless CLI `-p` runs cleanly with zero stdin read!
    const chunks: string[] = [];
    const origWrite = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array): boolean => {
      chunks.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      return true;
    }) as typeof process.stdout.write;
    try {
      const code = await runCli([
        "run",
        "-p",
        "Check workspace status",
        "--output-format",
        "json",
        "--permission-mode",
        "dontAsk",
      ]);
      expect(code).toBe(0);
    } finally {
      process.stdout.write = origWrite;
    }
    const cliJson = JSON.parse(chunks.join("")) as Record<string, unknown>;
    expect(cliJson["status"]).toBe("completed");
  });

  it("executes E2E PlanMode -> ActMode -> MandatoryVerifierGate self-healing loop, Eval Flywheel & deploy bundle checks", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "meowharness-e2e-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "quota_guard.js"),
        "function clampQuota(value) {\n" +
          "  if (value < 0) return 0;\n" +
          "  if (value > 105) return 105;\n" +
          "  return value;\n" +
          "}\n",
        "utf8",
      );

      const localFs = new LocalWorkspaceFS(tmpDir);
      const repoMap = new RepoMapBuilder(tmpDir).buildMap({
        chatFiles: ["quota_guard.js"],
        mentionedIdentifiers: ["clampQuota"],
      });
      expect(repoMap).toContain("quota_guard.js:");

      const checkpointer = new WorkspaceCheckpointer(tmpDir);
      expect((await checkpointer.capture("pre_fix")).length).toBeGreaterThanOrEqual(16);

      const principal = new Principal({
        tenant_id: "tenant_default",
        user_id: "eng_1",
        roles: ["engineer"],
        scopes: ["read", "write"],
      });
      const evidenceReg = new ModelContextHandleRegistry();
      const mockRag = async (_q: string, p: Principal): Promise<EvidenceItem[]> => [
        createEvidenceItem({
          evidence_id: "kb-quota-spec-01",
          tenant_id: p.tenant_id,
          acl_roles: ["public"],
          source_uri: "raw/quota_policy.md",
          locator: "L12",
          verbatim_text: "Quota policy: valid integer range is [0, 100].",
          score: 0.98,
        }),
      ];

      const readTool = new FixtureReadTool(localFs);
      const editTool = new FixtureEditTool(localFs);
      const ragTool = new MeowRagEvidenceTool({ backend: mockRag, registry: evidenceReg });
      const env = DeterministicEnv.deterministic({ namespace: "quota_e2e" });
      const transcript = new EventSourcedTranscriptStore(path.join(tmpDir, ".transcripts"), {
        env,
      });

      try {
        const planCtrl = new PlanModeController({ mode: PermissionMode.PLAN });
        const planLlm = new ScriptedLLM([
          createModelResponse({
            response_id: "p1",
            model: "plan-reasoner",
            provider: "scripted",
            message: createMessage({
              message_id: "pm1",
              role: "assistant",
              tool_calls: [
                createToolCall({
                  call_id: "pc1",
                  name: "read_file",
                  arguments: { path: "quota_guard.js" },
                }),
                createToolCall({
                  call_id: "pc2",
                  name: "meowrag_retrieve_evidence",
                  arguments: { query: "quota range", top_k: 3 },
                }),
              ],
            }),
            stop_reason: StopReason.TOOL_USE,
            usage: new UsageMetrics({ input_tokens: 150, output_tokens: 30, reasoning_tokens: 10 }),
          }),
          createModelResponse({
            response_id: "p2",
            model: "plan-reasoner",
            provider: "scripted",
            message: createMessage({
              message_id: "pm2",
              role: "assistant",
              content: "Plan: Clamp quota_guard.js upper bound to 100 per [chunk://1].",
            }),
            stop_reason: StopReason.COMPLETED,
            usage: new UsageMetrics({
              input_tokens: 200,
              output_tokens: 30,
              cache_read_tokens: 100,
            }),
          }),
        ]);

        const planLoop = new PureHarnessLoop({
          llm: planLlm,
          tools: [readTool, editTool, ragTool],
          planMode: planCtrl,
          evidenceRegistry: evidenceReg,
          transcript,
          env,
        });
        const planRes = await planLoop.arun({
          userInput: "Inspect quota_guard.js",
          principal,
          sessionId: "s1",
        });
        expect(
          planLlm.recorded_calls.every(
            (c) =>
              c.allowed_tools !== null &&
              !c.allowed_tools.includes("edit_file") &&
              c.tools.some((t) => t.name === "edit_file"),
          ),
        ).toBe(true);

        const draft = planCtrl.submitPlanDraft(planRes.final_answer);
        planCtrl.approvePlanAndEnterAct({
          expectedPlanHash: draft.plan_hash,
          approverId: "lead_1",
          targetMode: PermissionMode.ACCEPT_EDITS,
        });

        const verifier = new MandatoryVerifierGate({
          checkFn: () => verifyQuotaModule(tmpDir),
          maxReflections: 3,
        });

        const actLlm = new ScriptedLLM([
          createModelResponse({
            response_id: "a1",
            model: "act-coder",
            provider: "scripted",
            message: createMessage({
              message_id: "am1",
              role: "assistant",
              tool_calls: [
                createToolCall({
                  call_id: "ac1",
                  name: "edit_file",
                  arguments: {
                    path: "quota_guard.js",
                    old_text: "  if (value > 105) return 105;",
                    new_text: "  if (value > 99) return 99;",
                  },
                }),
              ],
            }),
            stop_reason: StopReason.TOOL_USE,
            usage: new UsageMetrics({ input_tokens: 180, output_tokens: 40 }),
          }),
          createModelResponse({
            response_id: "a2",
            model: "act-coder",
            provider: "scripted",
            message: createMessage({
              message_id: "am2",
              role: "assistant",
              content: "Fixed upper bound!",
            }),
            stop_reason: StopReason.COMPLETED,
            usage: new UsageMetrics({
              input_tokens: 200,
              output_tokens: 15,
              cache_read_tokens: 150,
            }),
          }),
          createModelResponse({
            response_id: "a3",
            model: "act-coder",
            provider: "scripted",
            message: createMessage({
              message_id: "am3",
              role: "assistant",
              tool_calls: [
                createToolCall({
                  call_id: "ac2",
                  name: "edit_file",
                  arguments: {
                    path: "quota_guard.js",
                    old_text: "  if (value > 99) return 99;",
                    new_text: "  if (value > 100) return 100;",
                  },
                }),
              ],
            }),
            stop_reason: StopReason.TOOL_USE,
            usage: new UsageMetrics({
              input_tokens: 240,
              output_tokens: 40,
              cache_read_tokens: 180,
            }),
          }),
          createModelResponse({
            response_id: "a4",
            model: "act-coder",
            provider: "scripted",
            message: createMessage({
              message_id: "am4",
              role: "assistant",
              content:
                "Updated quota_guard.js upper bound to 100 per [chunk://1]; verifier passed.",
            }),
            stop_reason: StopReason.COMPLETED,
            usage: new UsageMetrics({
              input_tokens: 260,
              output_tokens: 30,
              cache_read_tokens: 200,
            }),
          }),
        ]);

        const actLoop = new PureHarnessLoop({
          llm: actLlm,
          tools: [readTool, editTool, ragTool],
          planMode: planCtrl,
          verifier,
          evidenceRegistry: evidenceReg,
          transcript,
          env,
        });
        const actRes = await actLoop.arun({
          userInput: "Execute approved plan.",
          principal,
          sessionId: "s1",
        });

        expect(actRes.stop_reason).toBe(StopReason.COMPLETED);
        expect(actRes.verifier_status).toBe("achieved");
        expect(actRes.verifier_attempts).toBe(2);
        expect(actRes.workspace_mutated).toBe(true);
        expect(actRes.final_answer).toContain("[chunk://1]");
      } finally {
        transcript.close();
      }

      // 2. Eval Flywheel metrics
      expect(Number(passAtK(10, 5, 1).toFixed(4))).toBe(0.5);
      expect(Number(passPowK(0.95, 5).toFixed(4))).toBe(0.7738);
      expect(
        honestyGap({ selfReportedSuccess: true, externalVerifierPassed: false }),
      ).toBe(1.0);
      expect(cohensKappa([1, 0, 1, 0], [1, 0, 1, 0])).toBe(1.0);
      expect(
        new DualPerspectiveJudge((a, b) => (a === b ? 4 : 2)).score({
          candidate: "x",
          reference: "x",
        }),
      ).toBe(1.0);
      const rows = await runBoundedEval({
        rows: [
          ["a", 1],
          ["b", 0],
        ],
        evaluator: async (x) => [Number(x), Boolean(x)],
      });
      expect(rows.map((r) => r.row_id)).toEqual(["a", "b"]);
      expect(
        macroSuspectScore({ proximity: 1.0, frequency: 0.5, bridge: 0.5, role: 1.0 }),
      ).toBe(0.75);
      expect(
        ratchetKeepOrRevert({ l1: 0.95, l3: 0.92, baselineL3: 0.9 })["decision"],
      ).toBe("KEEP");

      // 3. Production delivery bundle invariants
      const dockerfile = fs.readFileSync(path.join(REPO_ROOT, "Dockerfile"), "utf8");
      expect(dockerfile).toContain("AS builder");
      expect(dockerfile).toContain("AS runtime");
      expect(dockerfile).toContain("USER 10001:10001");
      expect(dockerfile).toContain("/data");
      expect(fs.readFileSync(path.join(REPO_ROOT, "deploy", "nginx.conf"), "utf8")).toContain(
        "proxy_buffering off;",
      );
      const k8sYaml = fs.readFileSync(path.join(REPO_ROOT, "deploy", "k8s.yaml"), "utf8");
      expect(k8sYaml).toContain("meowharness-secrets");
      expect(k8sYaml).toContain("readOnlyRootFilesystem: true");
      expect(k8sYaml).toContain("NetworkPolicy");
      const ci = fs.readFileSync(
        path.join(REPO_ROOT, ".github", "workflows", "ci.yml"),
        "utf8",
      );
      expect(ci).toContain('RUN_LIVE_API_CALLS: "false"');
      expect(ci).toContain("offline-verify:");
      expect(ci).toContain("publish-release:");
      expect(fs.existsSync(path.join(REPO_ROOT, "evals", "promptfooconfig.yaml"))).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
