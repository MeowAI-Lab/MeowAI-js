/**
 * Wave 4 (P1 Hardening) + Wave 6 (5 Surfaces, Browser Slot, ACP 1.0, 8 Vehicles & ESM Lazy SDK) Tests.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";

import { issueSignedBearerToken } from "@meowai/core";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";

import { runChatRepl, runCli } from "../../src/cli.js";
import {
  ApprovalRequiredError,
  type BrowserBackendProtocol,
  BrowserSlotTool,
  CONTINUATION_PROMPT,
  DualCdpDomainGuard,
  EventSourcedTranscriptStore,
  FidesGuard,
  GovernancePolicyEngine,
  HookEngine,
  HookEvent,
  MeowHarnessService,
  MeowWikiKnowledgeTool,
  OTelGenAIRecorder,
  PermissionMode,
  PermissionTier,
  PlanModeController,
  Principal,
  PureHarnessLoop,
  RunConflictError,
  ScriptedLLM,
  SecretScrubber,
  StopReason,
  type ToolProtocol,
  type ToolResultEnvelope,
  ToolSpec,
  TransientInfraError,
  UsageMetrics,
  createHookOutcome,
  createMessage,
  createModelResponse,
  createRunEvent,
  createToolCall,
  dispatchGovernedTool,
  loadBrowser,
  loadMcpServer,
  loadServer,
  scrubExceptionChain,
  scrubTextSecrets,
} from "../../src/index.js";
import {
  HARNESS_MCP_TOOL_NAMES,
  buildMcpServer,
  resolveStdioPrincipal,
} from "../../src/mcp-entry.js";
import { createApp } from "../../src/server-entry.js";
import { ContextCompactionEngine } from "../../src/vehicles/context/compaction.js";
import {
  DoomLoopDetector,
  ToolCircuitBreaker,
} from "../../src/vehicles/resilience/budget-and-gateway.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "../..");

async function captureCliRun(argv: readonly string[]): Promise<{
  code: number;
  stdout: string;
  stderr: string;
}> {
  let stdout = "";
  let stderr = "";
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array): boolean => {
    stdout += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array): boolean => {
    stderr += typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8");
    return true;
  }) as typeof process.stderr.write;
  try {
    const code = await runCli(argv);
    return { code, stdout, stderr };
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

describe("Wave 4: P1 Hardening (loop, dispatch, transcript, models, errors)", () => {
  it("prevents O(N^2) priorMessages duplication in Transcript across multi-turn runs", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mh-w4-tr-"));
    const store = new EventSourcedTranscriptStore(dir);
    try {
      const llm = new ScriptedLLM([
        createModelResponse({
          response_id: "r1",
          model: "frontier-default",
          provider: "scripted",
          message: createMessage({ message_id: "a1", role: "assistant", content: "ans1" }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 10, output_tokens: 5 }),
        }),
        createModelResponse({
          response_id: "r2",
          model: "frontier-default",
          provider: "scripted",
          message: createMessage({ message_id: "a2", role: "assistant", content: "ans2" }),
          stop_reason: StopReason.COMPLETED,
          usage: new UsageMetrics({ input_tokens: 15, output_tokens: 5 }),
        }),
      ]);
      const loop = new PureHarnessLoop({ llm, transcript: store });
      const principal = new Principal({ tenant_id: "t_multi", user_id: "u1" });
      const r1 = await loop.arun({ userInput: "turn1", principal, sessionId: "s_multi" });
      const entriesAfter1 = store.loadEntries("s_multi", "t_multi");
      expect(entriesAfter1.length).toBe(3); // sys + usr1 + asst1

      await loop.arun({
        userInput: "turn2",
        principal,
        sessionId: "s_multi",
        priorMessages: r1.messages,
      });
      const entriesAfter2 = store.loadEntries("s_multi", "t_multi");
      expect(entriesAfter2.length).toBe(5); // only +usr2 +asst2, NO replay of sys/usr1/asst1!
    } finally {
      store[Symbol.dispose]();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("activates MAX_TOKENS Stage-2 continuation and never misclassifies truncated output as COMPLETED", async () => {
    const mkMaxTok = (id: string, text: string) =>
      createModelResponse({
        response_id: id,
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({ message_id: `m_${id}`, role: "assistant", content: text }),
        stop_reason: StopReason.MAX_TOKENS,
        usage: new UsageMetrics({ input_tokens: 10, output_tokens: 20 }),
      });

    // Case 1: recovers on Stage-2 continuation in loop.ts (pass high maxTokens >= 16384 so gateway hands MAX_TOKENS to loop)
    const llmRecover = new ScriptedLLM([
      mkMaxTok("mt1", "part1"),
      mkMaxTok("mt1b", "part1b"),
      mkMaxTok("mt1c", "part1c"),
      createModelResponse({
        response_id: "mt2",
        model: "frontier-default",
        provider: "scripted",
        message: createMessage({ message_id: "m_mt2", role: "assistant", content: "part2 done" }),
        stop_reason: StopReason.COMPLETED,
        usage: new UsageMetrics({ input_tokens: 20, output_tokens: 10 }),
      }),
    ]);
    const loop1 = new PureHarnessLoop({ llm: llmRecover });
    const res1 = await loop1.arun({
      userInput: "write long text",
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      maxSteps: 6,
      maxTokens: 16_384,
    });
    expect(res1.stop_reason).toBe(StopReason.COMPLETED);
    expect(res1.messages.some((m) => m.content === CONTINUATION_PROMPT)).toBe(true);

    // Case 2: stays truncated past continuation cap -> StopReason.MAX_TOKENS (never COMPLETED)
    const llmExhaust = new ScriptedLLM(
      Array.from({ length: 16 }, (_, i) => mkMaxTok(`e${i}`, `p${i}`)),
    );
    const loop2 = new PureHarnessLoop({ llm: llmExhaust });
    const res2 = await loop2.arun({
      userInput: "still truncated",
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
      maxSteps: 8,
      maxTokens: 16_384,
    });
    expect(res2.stop_reason).toBe(StopReason.MAX_TOKENS);
    expect(loop2.otel.completed_tasks).toBe(0);
  });

  it("aborts AbortSignal on tool timeout without unhandledRejection and sanitizes humanResponseOverride + POST_TOOL_USE output_chars", async () => {
    let signalAborted = false;
    const slowTool: ToolProtocol = {
      spec: new ToolSpec({
        name: "slow_probe",
        description: "Sleeps past timeout",
        permission_tier: PermissionTier.L0_READ,
        timeout_seconds: 0.02,
      }),
      execute: async ({ signal }) =>
        await new Promise<ToolResultEnvelope>((_resolve, reject) => {
          signal?.addEventListener("abort", () => {
            signalAborted = true;
            setTimeout(() => reject(new Error("late rejection after timeout")), 5);
          });
        }),
    };

    const postPayloads: Array<Record<string, unknown>> = [];
    const hooks = new HookEngine();
    hooks.register({
      hookId: "capture_len",
      event: HookEvent.POST_TOOL_USE,
      handler: (payload) => {
        postPayloads.push(payload);
        return createHookOutcome();
      },
    });
    const otel = new OTelGenAIRecorder({ allowedTools: ["slow_probe"] });
    const fides = new FidesGuard({ scrubber: new SecretScrubber(["TopSecretHumanKey99"]) });
    const host = {
      tool_map: { slow_probe: slowTool },
      circuit_breaker: new ToolCircuitBreaker(),
      policy: new GovernancePolicyEngine(),
      plan_mode: new PlanModeController({ mode: PermissionMode.DEFAULT }),
      hooks,
      compaction: new ContextCompactionEngine(),
      fides,
      doom_loop: new DoomLoopDetector(),
      otel,
    };
    const principal = new Principal({ tenant_id: "t1", user_id: "u1" });

    const timeoutRes = await dispatchGovernedTool(
      host,
      createToolCall({ call_id: "tc_slow", name: "slow_probe", arguments: {} }),
      slowTool,
      principal,
    );
    expect(timeoutRes.is_error).toBe(true);
    expect(timeoutRes.envelope.error_code).toBe("TOOL_TIMEOUT");
    expect(signalAborted).toBe(true);

    // Wait briefly to confirm late rejection does not crash process
    await new Promise((r) => setTimeout(r, 25));

    // humanResponseOverride must scrub secrets, record OTel span, and dispatch POST_TOOL_USE with output_chars
    const overrideRes = await dispatchGovernedTool(
      host,
      createToolCall({ call_id: "tc_override", name: "slow_probe", arguments: {} }),
      slowTool,
      principal,
      "tool",
      null,
      { humanResponseOverride: 'Approved with {"api_key": "TopSecretHumanKey99"}' },
    );
    expect(overrideRes.envelope.ok).toBe(true);
    expect(JSON.stringify(overrideRes.envelope.data)).not.toContain("TopSecretHumanKey99");
    expect(otel.spans.some((s) => s.attributes["meowharness.human_override"] === true)).toBe(true);
    expect(postPayloads.some((p) => typeof p["output_chars"] === "number" && (p["output_chars"] as number) > 0)).toBe(true);
  });

  it("enforces finite numeric validation and scrubs JSON/quoted secrets while preserving error subclasses", () => {
    expect(
      () => new Principal({ tenant_id: "t1", user_id: "u1", delegation_depth: Number.NaN }),
    ).toThrow(/delegation_depth/);
    expect(
      () => new Principal({ tenant_id: "t1", user_id: "u1", trust_score: Number.POSITIVE_INFINITY }),
    ).toThrow(/trust_score/);
    expect(() =>
      createRunEvent({
        seq: Number.NaN,
        run_id: "r1",
        event_type: "x",
        timestamp_utc: new Date(),
      }),
    ).toThrow(/seq/);
    expect(
      () =>
        new ToolSpec({
          name: "bad_to",
          description: "bad timeout",
          timeout_seconds: Number.NaN,
        }),
    ).toThrow(/timeout_seconds/);

    const scrubbed = scrubTextSecrets(
      '{"api_key": "secret123456", "password": "s3cr3tValue"} AKIAIOSFODNN7EXAMPLE',
    );
    expect(scrubbed).not.toContain("secret123456");
    expect(scrubbed).not.toContain("s3cr3tValue");
    expect(scrubbed).not.toContain("AKIAIOSFODNN7EXAMPLE");

    const apv = scrubExceptionChain(
      new ApprovalRequiredError('Need approval for password="hiddenSecret99"', {
        ticketId: "tkt_1",
        actionDigest: "dig_1",
      }),
    );
    expect(apv).toBeInstanceOf(ApprovalRequiredError);
    expect((apv as ApprovalRequiredError).ticket_id).toBe("tkt_1");
    expect(apv.message).not.toContain("hiddenSecret99");

    expect(
      scrubExceptionChain(new TransientInfraError("503", { statusCode: 503 })),
    ).toBeInstanceOf(TransientInfraError);
    expect(scrubExceptionChain(new RunConflictError("conflict"))).toBeInstanceOf(RunConflictError);
  });
});

describe("Wave 6: Browser Slot, ACP 1.0 Dual-Mode, 8-Vehicle Symmetry & ESM Lazy SDK", () => {
  it("validates BrowserSlotTool, DualCdpDomainGuard strict hostnames, and REST/MCP/CLI browser surfaces", async () => {
    const guard = new DualCdpDomainGuard(["*.example.com"]);
    expect(() => guard.assertNavigationAllowed("docs.example.com")).not.toThrow();
    expect(() => guard.assertNavigationAllowed("attacker.com@sub.example.com")).toThrow();
    expect(() => guard.assertNavigationAllowed("https://evil.com/.example.com")).toThrow();

    const mockBackend: BrowserBackendProtocol = {
      backend_name: "mock_playwright",
      navigate: async ({ url }) => ({
        url,
        status_code: 200,
        html_or_text: "<html><body>OK</body></html>",
        ax_tree_lines: ["root", "heading: Hello", "button: Submit"],
      }),
    };

    const defaultSvc = new MeowHarnessService();
    expect(defaultSvc.browser_slot_enabled).toBe(false);
    expect(defaultSvc.listComponents()["browser_slot_enabled"]).toBe(false);
    expect(defaultSvc.acpManifest()["browser_slot_enabled"]).toBe(false);
    await defaultSvc.aclose();

    const svc = new MeowHarnessService({
      enableBrowserSlot: true,
      browserAllowedDomains: ["docs.example.com"],
      browserBackend: mockBackend,
    });
    expect(svc.browser_slot_enabled).toBe(true);
    expect((svc.listComponents()["tools"] as string[])).toContain("browser_slot");
    expect(svc.acpManifest()["browser_slot_enabled"]).toBe(true);

    const tool = new BrowserSlotTool({
      allowedDomains: ["docs.example.com"],
      backend: mockBackend,
    });
    const navRes = await tool.execute({
      arguments: { action: "navigate", url: "https://docs.example.com/guide" },
      principal: new Principal({ tenant_id: "t1", user_id: "u1" }),
    });
    expect(navRes.ok).toBe(true);
    expect((navRes.data as Record<string, unknown>)["real_success"]).toBe(true);

    const app = createApp(svc);
    try {
      const headers = { host: "127.0.0.1:8090", authorization: "Bearer dev-eng-token" };
      const chkOk = await app.inject({
        method: "POST",
        url: "/v1/components/browser/check",
        headers,
        payload: { url: "https://docs.example.com/a" },
      });
      expect(chkOk.statusCode).toBe(200);
      expect(chkOk.json()["allowed"]).toBe(true);

      const chkDeny = await app.inject({
        method: "POST",
        url: "/v1/components/browser/check",
        headers,
        payload: { url: "https://evil.invalid/a" },
      });
      expect(chkDeny.statusCode).toBe(200);
      expect(chkDeny.json()["allowed"]).toBe(false);

      const axRes = await app.inject({
        method: "POST",
        url: "/v1/components/browser/ax-truncate",
        headers,
        payload: { lines: Array.from({ length: 20 }, (_, i) => `line_${i}`), max_lines: 5 },
      });
      expect(axRes.statusCode).toBe(200);
      expect(axRes.json()["truncated"]).toBe(true);

      const cropRes = await app.inject({
        method: "POST",
        url: "/v1/components/browser/crop",
        headers,
        payload: { image_width: 1000, image_height: 800, x1: 10, y1: 20, x2: 200, y2: 300 },
      });
      expect(cropRes.statusCode).toBe(200);
      expect(cropRes.json()["crop_box"]).toEqual([10, 20, 200, 300]);
    } finally {
      await app.close();
    }
  });

  it("supports ACP 1.0 dual-mode REST & JSON-RPC 2.0, tenant-isolated activated_skills, and V7/V8 endpoints", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mh-acp-"));
    const skillDir = path.join(tmp, ".agents", "skills", "code_audit");
    fs.mkdirSync(skillDir, { recursive: true });
    fs.writeFileSync(
      path.join(skillDir, "SKILL.md"),
      "---\nname: code_audit\ndescription: Audit helper\n---\nCheck invariants.\n",
      "utf8",
    );

    const hmacSecret = "test-acp-hmac-secret-at-least-32-chars!!";
    const svc = new MeowHarnessService({
      workspaceRoot: tmp,
      skillsRoot: path.join(tmp, ".agents", "skills"),
      envVars: { MEOWHARNESS_HMAC_SECRET: hmacSecret },
    });
    const app = createApp(svc);
    try {
      const tokA = issueSignedBearerToken({
        secret: hmacSecret,
        tenantId: "tenant_a",
        userId: "alice",
        roles: ["engineer"],
        scopes: ["read", "write"],
        audience: "https://meowharness.local/mcp",
      });
      const tokB = issueSignedBearerToken({
        secret: hmacSecret,
        tenantId: "tenant_b",
        userId: "bob",
        roles: ["engineer"],
        scopes: ["read", "write"],
        audience: "https://meowharness.local/mcp",
      });
      const hA = { host: "127.0.0.1:8090", authorization: `Bearer ${tokA}` };
      const hB = { host: "127.0.0.1:8090", authorization: `Bearer ${tokB}` };

      // Activate skill for tenant A only
      const act = await app.inject({
        method: "POST",
        url: "/v1/components/skills/code_audit/activate",
        headers: hA,
      });
      expect(act.statusCode).toBe(200);

      // Unauthenticated manifest keeps backward compatibility (no activated_skills leak)
      const pubMan = await app.inject({
        method: "GET",
        url: "/acp/manifest",
        headers: { host: "127.0.0.1:8090" },
      });
      expect(pubMan.statusCode).toBe(200);
      expect(pubMan.json()["protocol"]).toBe("acp/1.0");
      expect(pubMan.json()["activated_skills"]).toBeUndefined();

      // Authenticated manifest returns tenant-isolated activated_skills
      const manA = await app.inject({ method: "GET", url: "/acp/manifest", headers: hA });
      const manB = await app.inject({ method: "GET", url: "/acp/manifest", headers: hB });
      expect(manA.json()["activated_skills"]).toEqual(["code_audit"]);
      expect(manB.json()["activated_skills"]).toEqual([]);

      // ACP 1.0 REST session lifecycle
      const created = await app.inject({
        method: "POST",
        url: "/acp/sessions",
        headers: hA,
        payload: { title: "ACP REST Session", mode: "plan" },
      });
      expect(created.statusCode).toBe(201);
      const sid = created.json()["session_id"] as string;

      const modeRes = await app.inject({
        method: "POST",
        url: `/acp/sessions/${sid}/mode`,
        headers: hA,
        payload: { mode: "acceptEdits" },
      });
      expect(modeRes.statusCode).toBe(200);
      expect(modeRes.json()["mode"]).toBe("acceptEdits");

      const promptRes = await app.inject({
        method: "POST",
        url: `/acp/sessions/${sid}/prompt`,
        headers: hA,
        payload: { prompt: "Inspect workspace status" },
      });
      expect(promptRes.statusCode).toBe(200);
      expect(promptRes.json()["status"]).toBe("completed");

      // Cancel on already terminal run is idempotent -> cancelled: false
      const cancelTerminal = await app.inject({
        method: "POST",
        url: `/acp/sessions/${sid}/cancel`,
        headers: hA,
        payload: {},
      });
      expect(cancelTerminal.statusCode).toBe(200);
      expect(cancelTerminal.json()["cancelled"]).toBe(false);

      // ACP 1.0 JSON-RPC 2.0 lifecycle
      const rpcNew = await app.inject({
        method: "POST",
        url: "/acp/rpc",
        headers: hA,
        payload: { jsonrpc: "2.0", id: 1, method: "session/new", params: { title: "RPC Sess" } },
      });
      expect(rpcNew.statusCode).toBe(200);
      const rpcSid = rpcNew.json()["result"]["session_id"] as string;

      const rpcMode = await app.inject({
        method: "POST",
        url: "/acp/rpc",
        headers: hA,
        payload: {
          jsonrpc: "2.0",
          id: 2,
          method: "session/set_mode",
          params: { session_id: rpcSid, mode: "dontAsk" },
        },
      });
      expect(rpcMode.json()["result"]["mode"]).toBe("dontAsk");

      const rpcPrompt = await app.inject({
        method: "POST",
        url: "/acp/rpc",
        headers: hA,
        payload: {
          jsonrpc: "2.0",
          id: 3,
          method: "session/prompt",
          params: { session_id: rpcSid, prompt: "Hello via JSON-RPC" },
        },
      });
      expect(rpcPrompt.json()["result"]["status"]).toBe("completed");

      const rpcCancel = await app.inject({
        method: "POST",
        url: "/acp/rpc",
        headers: hA,
        payload: {
          jsonrpc: "2.0",
          id: 4,
          method: "session/cancel",
          params: { session_id: rpcSid },
        },
      });
      expect(rpcCancel.json()["result"]["cancelled"]).toBe(false);

      // V7 budget-estimate & V8 telemetry REST endpoints
      const budgetRes = await app.inject({
        method: "POST",
        url: "/v1/components/budget-estimate",
        headers: hA,
        payload: { model: "frontier-default", input_tokens: 1000, output_tokens: 500 },
      });
      expect(budgetRes.statusCode).toBe(200);
      expect(budgetRes.json()["model"]).toBe("frontier-default");
      expect(typeof budgetRes.json()["exact_usd"]).toBe("string");

      const telRes = await app.inject({
        method: "GET",
        url: "/v1/components/telemetry",
        headers: hA,
      });
      expect(telRes.statusCode).toBe(200);
      expect(telRes.json()["completed_tasks"]).toBeGreaterThanOrEqual(2);
    } finally {
      await app.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("exposes all 19 MCP tools, stdio env principal override, CLI subcommands, and chat REPL shortcuts", async () => {
    const overridden = resolveStdioPrincipal({
      MEOWHARNESS_STDIO_TENANT_ID: "tenant_env",
      MEOWHARNESS_STDIO_USER_ID: "stdio_ops",
      MEOWHARNESS_STDIO_ROLES: "admin,engineer",
    });
    expect(overridden.tenant_id).toBe("tenant_env");
    expect(overridden.user_id).toBe("stdio_ops");
    expect(overridden.roles).toEqual(["admin", "engineer"]);

    const svc = new MeowHarnessService({ browserAllowedDomains: ["docs.example.com"] });
    const mcp = buildMcpServer(svc, { defaultPrincipal: overridden });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "w6-test", version: "0.1.0" });
    await Promise.all([mcp.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const listed = await client.listTools();
      const names = listed.tools.map((t) => t.name).sort();
      expect(names).toEqual([...HARNESS_MCP_TOOL_NAMES].sort());
      expect(names.length).toBe(19);

      const bud = await client.callTool({
        name: "harness_component_budget_estimate",
        arguments: { model: "frontier-default", input_tokens: 2000, output_tokens: 1000 },
      });
      expect(JSON.stringify(bud)).toContain("exact_usd");

      const bChk = await client.callTool({
        name: "harness_component_browser_check",
        arguments: { url: "https://docs.example.com/ok" },
      });
      const bChkText = (bChk.content as Array<{ text: string }>)[0]!.text;
      expect(JSON.parse(bChkText)["allowed"]).toBe(true);
    } finally {
      await client.close();
      await mcp.close();
      await svc.aclose();
    }

    // CLI subcommands: compact, budget-estimate, browser check|ax-truncate|crop
    const cmpCli = await captureCliRun([
      "compact",
      "--messages",
      JSON.stringify([
        { role: "user", content: "m1" },
        { role: "assistant", content: "m2" },
        { role: "user", content: "m3" },
        { role: "assistant", content: "m4" },
      ]),
      "--target-count",
      "2",
    ]);
    expect(cmpCli.code).toBe(0);
    expect(JSON.parse(cmpCli.stdout)["after_count"]).toBeLessThanOrEqual(2);

    const budCli = await captureCliRun([
      "budget-estimate",
      "--model",
      "frontier-default",
      "--input-tokens",
      "1000",
      "--output-tokens",
      "500",
    ]);
    expect(budCli.code).toBe(0);
    expect(JSON.parse(budCli.stdout)["model"]).toBe("frontier-default");

    const brCli = await captureCliRun([
      "browser",
      "check",
      "--url",
      "https://docs.example.com/x",
      "--allow-domain",
      "docs.example.com",
    ]);
    expect(brCli.code).toBe(0);
    expect(JSON.parse(brCli.stdout)["allowed"]).toBe(true);

    const cropCli = await captureCliRun([
      "browser",
      "crop",
      "--width",
      "500",
      "--height",
      "400",
      "--x1",
      "10",
      "--y1",
      "10",
      "--x2",
      "100",
      "--y2",
      "100",
    ]);
    expect(cropCli.code).toBe(0);
    expect(JSON.parse(cropCli.stdout)["crop_box"]).toEqual([10, 10, 100, 100]);

    // Chat REPL shortcuts: /compact, /policy, /repomap
    const chatSvc = new MeowHarnessService();
    const input = new PassThrough();
    const output = new PassThrough();
    let outBuf = "";
    output.on("data", (c) => {
      outBuf += c.toString("utf8");
    });
    const chatDone = runChatRepl({ service: chatSvc, input, output });
    input.write("hello\n/compact\n/policy shell_exec git status\n/repomap 256\n/exit\n");
    input.end();
    const chatCode = await chatDone;
    await chatSvc.aclose();
    expect(chatCode).toBe(0);
    expect(outBuf).toContain("before_count");
    expect(outBuf).toContain("rule_id");
    expect(outBuf).toContain("repo_map");
  });

  it("verifies zero eager import of fastify/@modelcontextprotocol/sdk/cli from src/index.ts & src/sdk.ts and working lazy loaders", async () => {
    expect(MeowWikiKnowledgeTool).toBeDefined();
    const srv = await loadServer();
    expect(typeof srv.createApp).toBe("function");
    const mcpMod = await loadMcpServer();
    expect(typeof mcpMod.buildMcpServer).toBe("function");
    const brMod = await loadBrowser();
    expect(typeof brMod.BrowserSlotTool).toBe("function");

    // Static import/export check on source entrypoints (strip comments first)
    const stripComments = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    const indexSrc = stripComments(fs.readFileSync(path.join(REPO_ROOT, "src", "index.ts"), "utf8"));
    const sdkSrc = stripComments(fs.readFileSync(path.join(REPO_ROOT, "src", "sdk.ts"), "utf8"));
    for (const forbidden of [
      "fastify",
      "@modelcontextprotocol/sdk",
      "./cli.js",
      "./surfaces/app.js",
      "./surfaces/rest-sse.js",
      "./surfaces/mcp-server.js",
    ]) {
      expect(indexSrc).not.toContain(forbidden);
      expect(sdkSrc).not.toContain(forbidden);
    }

    // Subprocess check on built dist/index.js & dist/sdk.js if present
    const distIndex = path.join(REPO_ROOT, "dist", "index.js");
    const distSdk = path.join(REPO_ROOT, "dist", "sdk.js");
    if (fs.existsSync(distIndex) && fs.existsSync(distSdk)) {
      const script = `
        import * as idx from ${JSON.stringify(distIndex)};
        import * as sdk from ${JSON.stringify(distSdk)};
        const required = ["PureHarnessLoop", "createModelResponse", "createMessage", "StopReason", "UsageMetrics", "Principal"];
        for (const k of required) {
          if (!(k in idx) || !(k in sdk)) {
            throw new Error("Missing required export: " + k);
          }
        }
        const loaded = process.moduleLoadList ?? [];
        console.log(JSON.stringify({ ok: true, hasFastify: loaded.some(x => x.includes("fastify")) }));
      `;
      const out = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
        encoding: "utf8",
      });
      expect(JSON.parse(out.trim())["ok"]).toBe(true);
    }
  });
});
